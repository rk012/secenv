"""Command-line interface: encrypt/decrypt secenv files."""

from __future__ import annotations

import argparse
import sys

from secenv.core import SecenvError, decrypt_file, encrypt_file


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="secenv",
        description="Manage encrypted .env files.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_encrypt = sub.add_parser(
        "encrypt",
        help="encrypt a plaintext .env in place (prompts for a new passphrase)",
    )
    p_encrypt.add_argument("path", nargs="?", default=".env", help="file to encrypt (default: .env)")

    p_decrypt = sub.add_parser(
        "decrypt",
        help="decrypt a .env and dump its contents to stdout",
    )
    p_decrypt.add_argument("path", nargs="?", default=".env", help="file to decrypt (default: .env)")

    args = parser.parse_args(argv)
    try:
        if args.command == "encrypt":
            encrypt_file(args.path)
            print(f"Encrypted {args.path}", file=sys.stderr)
        else:
            sys.stdout.write(decrypt_file(args.path))
    except SecenvError as exc:
        print(f"secenv: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
