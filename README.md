# secenv

Drop-in replacement for [python-dotenv](https://github.com/theskumar/python-dotenv)'s
`load_dotenv()` that keeps the `.env` file **encrypted at rest**. On load, the user is
prompted for a passphrase to decrypt it; declared-but-missing variables are collected
interactively and saved back encrypted.

**Threat model:** prevents secrets from sitting in plaintext files on shared machines.
It does *not* protect against someone reading the memory or environment of your running
process.

## Install

Not on PyPI — install from GitHub:

```sh
uv add git+https://github.com/rk012/secenv
```

## Usage

```python
from secenv import require, load_dotenv

require("API_KEY", "DATABASE_URL")
load_dotenv()
```

Behavior of `load_dotenv(path=".env")`:

- **Encrypted `.env` exists** → prompts for the passphrase (3 attempts), decrypts, and
  loads. Any required var still missing is prompted for and the file is re-saved.
- **Plaintext `.env` exists** (legacy) → loads it with normal dotenv semantics, prompts
  for a new passphrase (entered twice), and rewrites the file encrypted. No plaintext
  survives at rest.
- **No `.env`** → prompts for every required var not already in the environment, then
  for a new passphrase, and creates the encrypted file. If everything is already
  satisfied by the environment, no file is created.

Details:

- Variables already set in `os.environ` are never overridden and count as satisfying a
  `require()` declaration (matching python-dotenv's no-override default).
- `require()` is optional and cumulative; undeclared variables found in the file are
  loaded and preserved too.
- The path is resolved relative to the working directory — no upward directory search.
  Pass `load_dotenv(path=...)` to point elsewhere.
- Prompts read/write `/dev/tty`, so they work even when stdio is piped. Passphrase
  input is hidden; variable values are echoed.

## CLI

The package installs a `secenv` command (`uvx --from git+https://github.com/rk012/secenv secenv ...` also works without installing):

```sh
secenv encrypt [path]   # encrypt a plaintext .env in place (default: ./.env)
secenv decrypt [path]   # decrypt and dump contents to stdout
```

`encrypt` prompts for a new passphrase (entered twice) and refuses files that are
already encrypted. It applies the same semantics as automatic migration: values are
parsed with full dotenv rules (including `${VAR}` interpolation) and re-serialized,
so comments are not preserved. `decrypt` prints the stored dotenv payload — redirect
to a file if you need to edit and re-encrypt:

```sh
secenv decrypt > .env   # careful: plaintext on disk again
# edit...
secenv encrypt
```

Both honor `SECENV_PASSPHRASE`. Errors go to stderr with exit code 1.

## Non-interactive use

Set `SECENV_PASSPHRASE` to skip the passphrase prompt (e.g. under `nohup`, cron, or
systemd). A wrong value fails immediately with no retry. Required variables that are
missing entirely still raise `NonInteractiveError` when no terminal is available —
provide them via the environment.

## File format

```
#!secenv v1
<base64 salt>
<Fernet token>
```

The key is derived with scrypt (n=2^15, r=8, p=1) and the payload is Fernet-encrypted
(AES-128-CBC + HMAC, authenticated — a wrong passphrase is detected cleanly). The
decrypted payload is standard dotenv syntax, parsed by python-dotenv itself. One
deliberate difference: `${VAR}` interpolation is disabled inside encrypted payloads so
that stored values round-trip literally (it still applies when migrating a legacy
plaintext file). Writes are atomic (temp file + rename) with `0600` permissions.

## Errors

All exceptions subclass `secenv.SecenvError`: `DecryptionError` (bad passphrase),
`NonInteractiveError` (prompt needed but no terminal).

## Development

```sh
uv sync
uv run pytest
```
