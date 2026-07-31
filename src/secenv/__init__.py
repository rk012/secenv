"""secenv: drop-in dotenv replacement with an encrypted .env at rest."""

from secenv.core import (
    DecryptionError,
    NonInteractiveError,
    SecenvError,
    decrypt_file,
    encrypt_file,
    load_dotenv,
    require,
)

__all__ = [
    "DecryptionError",
    "NonInteractiveError",
    "SecenvError",
    "decrypt_file",
    "encrypt_file",
    "load_dotenv",
    "require",
]
