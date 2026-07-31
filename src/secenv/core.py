"""Encrypted drop-in replacement for python-dotenv's load_dotenv."""

from __future__ import annotations

import base64
import getpass
import hashlib
import io
import os
import re
import sys
import tempfile
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from dotenv import dotenv_values

_MAGIC = "#!secenv v1"
_PASSPHRASE_ENV_VAR = "SECENV_PASSPHRASE"
_MAX_ATTEMPTS = 3

_SALT_BYTES = 16
_SCRYPT_N = 2**15
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_MAXMEM = 2**26

# Values matching this are written unquoted; everything else is double-quoted
# with \\, \" and \n escapes (which python-dotenv decodes on read).
_BARE_SAFE = re.compile(r"^[A-Za-z0-9_.:/@+-]+$")
_VALID_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

_REQUIRED: dict[str, None] = {}  # insertion-ordered set of declared var names


class SecenvError(Exception):
    """Base class for all secenv errors."""


class DecryptionError(SecenvError):
    """The passphrase did not decrypt the file."""


class NonInteractiveError(SecenvError):
    """A prompt was needed but no interactive terminal is available."""


def require(*names: str) -> None:
    """Declare env vars that load_dotenv() must ensure exist.

    Cumulative across calls. A var already present in os.environ counts as
    satisfied; otherwise it must be in the file or is collected interactively.
    """
    for name in names:
        if not _VALID_NAME.match(name):
            raise ValueError(f"invalid environment variable name: {name!r}")
        _REQUIRED.setdefault(name)


def load_dotenv(path: str | os.PathLike[str] = ".env") -> bool:
    """Load an encrypted .env, collecting any missing required vars.

    Returns True if any values were loaded or collected.
    """
    path = Path(path)
    values: dict[str, str] = {}
    passphrase: str | None = None
    dirty = False

    if path.exists():
        text = _read_text(path)
        if text.startswith(_MAGIC):
            plaintext, passphrase = _decrypt(text, path)
            # Our own payloads always hold literal values, so ${VAR}
            # interpolation is disabled to keep round-trips lossless.
            parsed = dotenv_values(stream=io.StringIO(plaintext), interpolate=False)
        else:
            # Legacy plaintext file: load with full dotenv semantics, then
            # migrate it to encrypted form below.
            parsed = dotenv_values(stream=io.StringIO(text))
            dirty = True
        values = {k: v for k, v in parsed.items() if v is not None}

    for name in _REQUIRED:
        if name not in values and name not in os.environ:
            values[name] = _prompt_value(name)
            dirty = True

    if dirty:
        if passphrase is None:
            passphrase = _new_passphrase(path)
        _write_encrypted(path, values, passphrase)

    for key, value in values.items():
        if key not in os.environ:
            os.environ[key] = value
    return bool(values)


def encrypt_file(path: str | os.PathLike[str]) -> None:
    """Encrypt a plaintext dotenv file in place.

    Prompts for a new passphrase (or uses SECENV_PASSPHRASE). Applies the same
    semantics as the automatic migration in load_dotenv(): values are parsed
    with full dotenv rules (including ${VAR} interpolation), then re-serialized
    literally — comments are not preserved.
    """
    path = Path(path)
    if not path.exists():
        raise SecenvError(f"{path} does not exist")
    text = _read_text(path)
    if text.startswith(_MAGIC):
        raise SecenvError(f"{path} is already encrypted")
    parsed = dotenv_values(stream=io.StringIO(text))
    values = {k: v for k, v in parsed.items() if v is not None}
    _write_encrypted(path, values, _new_passphrase(path))


def decrypt_file(path: str | os.PathLike[str]) -> str:
    """Decrypt an encrypted dotenv file and return its plaintext payload."""
    path = Path(path)
    if not path.exists():
        raise SecenvError(f"{path} does not exist")
    text = _read_text(path)
    if not text.startswith(_MAGIC):
        raise SecenvError(f"{path} is not an encrypted secenv file")
    plaintext, _ = _decrypt(text, path)
    return plaintext


def _read_text(path: Path) -> str:
    try:
        return path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SecenvError(f"{path} is not valid UTF-8; refusing to load") from exc


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    raw = hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        maxmem=_SCRYPT_MAXMEM,
        dklen=32,
    )
    return base64.urlsafe_b64encode(raw)


def _parse_encrypted(text: str, path: Path) -> tuple[bytes, bytes]:
    lines = text.splitlines()
    if len(lines) < 3:
        raise SecenvError(f"{path} is not a valid secenv file (truncated)")
    try:
        salt = base64.b64decode(lines[1], validate=True)
    except Exception as exc:
        raise SecenvError(f"{path} has a corrupt salt line") from exc
    return salt, lines[2].encode("ascii")


def _decrypt(text: str, path: Path) -> tuple[str, str]:
    """Return (plaintext, passphrase), prompting with retries as needed."""
    salt, token = _parse_encrypted(text, path)
    env_pw = os.environ.get(_PASSPHRASE_ENV_VAR) or None

    attempts = 1 if env_pw is not None else _MAX_ATTEMPTS
    for attempt in range(attempts):
        pw = env_pw if env_pw is not None else _getpass_from_tty(f"Passphrase for {path}: ")
        try:
            plaintext = Fernet(_derive_key(pw, salt)).decrypt(token)
            return plaintext.decode("utf-8"), pw
        except InvalidToken:
            if env_pw is not None:
                raise DecryptionError(
                    f"{_PASSPHRASE_ENV_VAR} does not decrypt {path}"
                ) from None
            if attempt < attempts - 1:
                _tty_print("Wrong passphrase, try again.")
    raise DecryptionError(f"failed to decrypt {path} after {attempts} attempts")


def _new_passphrase(path: Path) -> str:
    env_pw = os.environ.get(_PASSPHRASE_ENV_VAR) or None
    if env_pw is not None:
        return env_pw
    while True:
        pw = _getpass_from_tty(f"New passphrase for {path}: ")
        if not pw:
            _tty_print("Passphrase cannot be empty; try again.")
            continue
        if pw == _getpass_from_tty("Confirm passphrase: "):
            return pw
        _tty_print("Passphrases do not match; try again.")


def _prompt_value(name: str) -> str:
    while True:
        value = _input_from_tty(f"Enter value for {name}: ")
        if value:
            return value
        _tty_print(f"{name} cannot be empty; try again.")


def _quote(value: str) -> str:
    if value and _BARE_SAFE.match(value):
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return f'"{escaped}"'


def _write_encrypted(path: Path, values: dict[str, str], passphrase: str) -> None:
    salt = os.urandom(_SALT_BYTES)
    body = "".join(f"{key}={_quote(value)}\n" for key, value in values.items())
    token = Fernet(_derive_key(passphrase, salt)).encrypt(body.encode("utf-8"))
    content = f"{_MAGIC}\n{base64.b64encode(salt).decode('ascii')}\n{token.decode('ascii')}\n"

    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# --- terminal I/O (patchable seams for tests) ---


def _input_from_tty(prompt: str) -> str:
    try:
        tty = open("/dev/tty", "r+", errors="replace")
    except OSError as exc:
        raise NonInteractiveError(
            f"cannot prompt ({prompt.strip()}) — no interactive terminal; "
            f"provide the value via the environment or set {_PASSPHRASE_ENV_VAR}"
        ) from exc
    with tty:
        tty.write(prompt)
        tty.flush()
        line = tty.readline()
    if line == "":
        raise NonInteractiveError("unexpected EOF while reading from terminal")
    return line.rstrip("\r\n")


def _getpass_from_tty(prompt: str) -> str:
    try:
        open("/dev/tty", "r+").close()
    except OSError as exc:
        raise NonInteractiveError(
            f"cannot prompt for a passphrase — no interactive terminal; "
            f"set {_PASSPHRASE_ENV_VAR} to run non-interactively"
        ) from exc
    return getpass.getpass(prompt)


def _tty_print(message: str) -> None:
    try:
        with open("/dev/tty", "w") as tty:
            tty.write(message + "\n")
    except OSError:
        sys.stderr.write(message + "\n")
