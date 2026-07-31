import os
import stat

import pytest

import secenv
from secenv import cli, core

PW = "correct horse"


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    core._REQUIRED.clear()
    saved = os.environ.copy()
    monkeypatch.delenv("SECENV_PASSPHRASE", raising=False)
    yield
    os.environ.clear()
    os.environ.update(saved)
    core._REQUIRED.clear()


class Prompter:
    """Feeds canned answers to the terminal-I/O seams and records calls."""

    def __init__(self, monkeypatch, values=(), passphrases=()):
        self.values = list(values)
        self.passphrases = list(passphrases)
        self.value_prompts = []
        self.passphrase_prompts = []
        monkeypatch.setattr(core, "_input_from_tty", self._input)
        monkeypatch.setattr(core, "_getpass_from_tty", self._getpass)
        monkeypatch.setattr(core, "_tty_print", lambda msg: None)

    def _input(self, prompt):
        self.value_prompts.append(prompt)
        assert self.values, f"unexpected value prompt: {prompt}"
        return self.values.pop(0)

    def _getpass(self, prompt):
        self.passphrase_prompts.append(prompt)
        assert self.passphrases, f"unexpected passphrase prompt: {prompt}"
        return self.passphrases.pop(0)


def no_prompts(monkeypatch):
    def boom(prompt):
        raise AssertionError(f"unexpected prompt: {prompt}")

    monkeypatch.setattr(core, "_input_from_tty", boom)
    monkeypatch.setattr(core, "_getpass_from_tty", boom)


def make_encrypted(path, values, passphrase=PW):
    core._write_encrypted(path, values, passphrase)


def test_create_new_file_prompts_and_saves(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    secenv.require("SE_API_KEY", "SE_DB_URL")
    p = Prompter(monkeypatch, values=["k1", "postgres://x"], passphrases=[PW, PW])

    assert secenv.load_dotenv(path) is True
    assert os.environ["SE_API_KEY"] == "k1"
    assert os.environ["SE_DB_URL"] == "postgres://x"
    assert path.read_text().startswith(core._MAGIC)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert len(p.passphrase_prompts) == 2  # new + confirm


def test_load_existing_encrypted(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    make_encrypted(path, {"SE_API_KEY": "k1"})
    secenv.require("SE_API_KEY")
    p = Prompter(monkeypatch, passphrases=[PW])

    assert secenv.load_dotenv(path) is True
    assert os.environ["SE_API_KEY"] == "k1"
    assert p.value_prompts == []


def test_wrong_passphrase_three_attempts(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    make_encrypted(path, {"A": "1"})
    p = Prompter(monkeypatch, passphrases=["nope", "nope", "nope"])

    with pytest.raises(secenv.DecryptionError):
        secenv.load_dotenv(path)
    assert len(p.passphrase_prompts) == 3


def test_env_var_passphrase(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    make_encrypted(path, {"SE_TOKEN": "t"})
    monkeypatch.setenv("SECENV_PASSPHRASE", PW)
    no_prompts(monkeypatch)

    assert secenv.load_dotenv(path) is True
    assert os.environ["SE_TOKEN"] == "t"


def test_env_var_passphrase_wrong_fails_immediately(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    make_encrypted(path, {"A": "1"})
    monkeypatch.setenv("SECENV_PASSPHRASE", "wrong")
    no_prompts(monkeypatch)

    with pytest.raises(secenv.DecryptionError):
        secenv.load_dotenv(path)


def test_migration_from_plaintext(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    path.write_text('SE_FOO=bar\nSE_QUOTED="a b c"\n# comment\n')
    Prompter(monkeypatch, passphrases=[PW, PW])

    assert secenv.load_dotenv(path) is True
    assert os.environ["SE_FOO"] == "bar"
    assert os.environ["SE_QUOTED"] == "a b c"
    assert path.read_text().startswith(core._MAGIC)

    # reload in a fresh environ to prove the migrated file round-trips
    del os.environ["SE_FOO"], os.environ["SE_QUOTED"]
    Prompter(monkeypatch, passphrases=[PW])
    assert secenv.load_dotenv(path) is True
    assert os.environ["SE_FOO"] == "bar"


def test_environ_satisfies_requirement_no_file_created(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    monkeypatch.setenv("SE_PRESENT", "already-here")
    secenv.require("SE_PRESENT")
    no_prompts(monkeypatch)

    assert secenv.load_dotenv(path) is False
    assert not path.exists()


def test_existing_environ_not_overridden(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    make_encrypted(path, {"SE_FOO": "file-value"})
    monkeypatch.setenv("SE_FOO", "shell-value")
    Prompter(monkeypatch, passphrases=[PW])

    secenv.load_dotenv(path)
    assert os.environ["SE_FOO"] == "shell-value"


def test_empty_value_input_reprompts(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    secenv.require("SE_KEY")
    p = Prompter(monkeypatch, values=["", "real-value"], passphrases=[PW, PW])

    secenv.load_dotenv(path)
    assert os.environ["SE_KEY"] == "real-value"
    assert len(p.value_prompts) == 2


def test_missing_var_without_tty_raises(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    secenv.require("SE_MISSING")

    def no_tty(prompt):
        raise secenv.NonInteractiveError("no terminal")

    monkeypatch.setattr(core, "_input_from_tty", no_tty)
    monkeypatch.setattr(core, "_getpass_from_tty", no_tty)

    with pytest.raises(secenv.NonInteractiveError):
        secenv.load_dotenv(path)


def test_undeclared_vars_preserved_on_resave(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    make_encrypted(path, {"SE_EXTRA": "kept"})
    secenv.require("SE_NEW")
    Prompter(monkeypatch, values=["added"], passphrases=[PW])

    secenv.load_dotenv(path)

    del os.environ["SE_EXTRA"], os.environ["SE_NEW"]
    Prompter(monkeypatch, passphrases=[PW])
    secenv.load_dotenv(path)
    assert os.environ["SE_EXTRA"] == "kept"
    assert os.environ["SE_NEW"] == "added"


def test_new_passphrase_confirm_mismatch_retries(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    secenv.require("SE_KEY")
    p = Prompter(monkeypatch, values=["v"], passphrases=["a", "b", PW, PW])

    secenv.load_dotenv(path)
    assert len(p.passphrase_prompts) == 4

    del os.environ["SE_KEY"]
    Prompter(monkeypatch, passphrases=[PW])
    secenv.load_dotenv(path)
    assert os.environ["SE_KEY"] == "v"


def test_special_characters_roundtrip(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    gnarly = 'he said "hi"\nline2 $VAR ${OTHER} \\slash # not a comment'
    make_encrypted(path, {"SE_GNARLY": gnarly, "SE_EMPTY_OK": "x"})
    Prompter(monkeypatch, passphrases=[PW])

    secenv.load_dotenv(path)
    assert os.environ["SE_GNARLY"] == gnarly


def test_require_rejects_bad_names():
    with pytest.raises(ValueError):
        secenv.require("BAD NAME")
    with pytest.raises(ValueError):
        secenv.require("1LEADING")
    with pytest.raises(ValueError):
        secenv.require("")


def test_no_file_nothing_required(tmp_path, monkeypatch):
    no_prompts(monkeypatch)
    assert secenv.load_dotenv(tmp_path / ".env") is False
    assert not (tmp_path / ".env").exists()


def test_cli_encrypt_in_place(tmp_path, monkeypatch, capsys):
    path = tmp_path / ".env"
    path.write_text('SE_FOO=bar\nSE_QUOTED="a b"\n')
    Prompter(monkeypatch, passphrases=[PW, PW])

    assert cli.main(["encrypt", str(path)]) == 0
    assert path.read_text().startswith(core._MAGIC)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    monkeypatch.setenv("SECENV_PASSPHRASE", PW)
    plaintext = secenv.decrypt_file(path)
    assert "SE_FOO=bar" in plaintext
    assert 'SE_QUOTED="a b"' in plaintext


def test_cli_encrypt_already_encrypted(tmp_path, monkeypatch, capsys):
    path = tmp_path / ".env"
    make_encrypted(path, {"A": "1"})
    no_prompts(monkeypatch)

    assert cli.main(["encrypt", str(path)]) == 1
    assert "already encrypted" in capsys.readouterr().err


def test_cli_decrypt_to_stdout(tmp_path, monkeypatch, capsys):
    path = tmp_path / ".env"
    make_encrypted(path, {"SE_FOO": "bar"})
    monkeypatch.setenv("SECENV_PASSPHRASE", PW)
    no_prompts(monkeypatch)

    assert cli.main(["decrypt", str(path)]) == 0
    assert "SE_FOO=bar" in capsys.readouterr().out


def test_cli_decrypt_plaintext_errors(tmp_path, monkeypatch, capsys):
    path = tmp_path / ".env"
    path.write_text("SE_FOO=bar\n")
    no_prompts(monkeypatch)

    assert cli.main(["decrypt", str(path)]) == 1
    assert "not an encrypted secenv file" in capsys.readouterr().err


def test_cli_missing_file_errors(tmp_path, monkeypatch, capsys):
    no_prompts(monkeypatch)
    assert cli.main(["decrypt", str(tmp_path / "nope.env")]) == 1
    assert cli.main(["encrypt", str(tmp_path / "nope.env")]) == 1
    assert "does not exist" in capsys.readouterr().err
