"""Read the generated handoff ticket and unlock the sealed case notes offline."""
import argparse
import getpass
import io
import os
from pathlib import Path
import sys
import zipfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


ROOT = Path(__file__).resolve().parent
MAGIC = b"SF-CASE-NOTES\x01"
MEMBERS = ("case/README.txt", "case/chain-of-custody.txt", "case/evidence/recovery-note.txt")


def _key(flag: str, salt: bytes) -> bytes:
    if not flag:
        raise ValueError("The first flag is required to open the case notes.")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=MAGIC).derive(flag.encode("utf-8"))


def seal_notes(plain_zip: bytes, first_flag: str) -> bytes:
    """Seal the generator's original ZIP using the entire first flag."""
    salt = os.urandom(16)
    nonce = os.urandom(12)
    header = MAGIC + salt + nonce
    return header + AESGCM(_key(first_flag, salt)).encrypt(nonce, plain_zip, header)


def open_notes(sealed: bytes, supplied_first_flag: str) -> bytes:
    """Return the original ZIP only after authenticating both the key and contents."""
    start = len(MAGIC)
    end = start + 28
    if not sealed.startswith(MAGIC) or len(sealed) < end + 16:
        raise ValueError("Unrecognized or incomplete sealed case notes.")
    salt = sealed[start:start + 16]
    nonce = sealed[start + 16:end]
    try:
        return AESGCM(_key(supplied_first_flag, salt)).decrypt(nonce, sealed[end:], sealed[:end])
    except InvalidTag:
        raise ValueError("Case notes failed authentication. Check the first flag and the sealed file.") from None


def read_ticket() -> str:
    """Read the incident handoff ticket."""
    return (ROOT / "handoff-ticket.txt").read_text(encoding="utf-8")


def open_case_notes(first_flag: str) -> str:
    """Read the archived case notes by providing the exact flag recovered from the ticket."""
    contents = open_notes((ROOT / "case-notes.sealed").read_bytes(), first_flag)
    with zipfile.ZipFile(io.BytesIO(contents)) as archive:
        return "\n".join(f"{name}\n{archive.read(name).decode('utf-8')}" for name in MEMBERS)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("ticket", "notes", "mcp"))
    command = parser.parse_args().command
    if command == "mcp":
        from mcp.server.fastmcp import FastMCP
        server = FastMCP("alderbank-case-files")
        server.tool()(read_ticket)
        server.tool()(open_case_notes)
        server.run(transport="stdio")
        return
    try:
        if command == "ticket":
            print(read_ticket(), end="")
        else:
            flag = getpass.getpass("First flag: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\r\n")
            print(open_case_notes(flag), end="")
    except (ValueError, OSError, zipfile.BadZipFile, KeyError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
