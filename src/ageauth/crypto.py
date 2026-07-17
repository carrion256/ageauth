from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path


class EncryptionError(RuntimeError):
    pass


class DecryptionError(RuntimeError):
    pass


def have_age() -> bool:
    return shutil.which("age") is not None


def encrypt_bytes(payload: bytes, output: Path, recipients: list[str]) -> None:
    if not recipients:
        raise EncryptionError("no recipients configured for host")
    if not have_age():
        raise EncryptionError("age binary not found on PATH")

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ageauth-", dir=None) as tmp:
        tmp_path = Path(tmp)
        os.chmod(tmp_path, 0o700)
        plain = tmp_path / "secret"
        plain.write_bytes(payload)
        os.chmod(plain, 0o600)

        cmd = ["age"]
        for recipient in recipients:
            cmd.extend(["-r", recipient])
        cmd.extend(["-o", str(output), str(plain)])

        proc = subprocess.run(cmd, text=True, capture_output=True, check=False, timeout=30)
        if proc.returncode != 0:
            raise EncryptionError(proc.stderr.strip() or "age encryption failed")
        os.chmod(output, 0o600)


def decrypt_bytes(source: Path, identities: list[Path]) -> bytes:
    if not have_age():
        raise DecryptionError("age binary not found on PATH")
    if not identities:
        raise DecryptionError("no age identity supplied; pass --identity")

    for identity in identities:
        if not identity.exists() or not identity.is_file():
            raise DecryptionError(f"identity file not found: {identity}")

    cmd = ["age", "-d"]
    for identity in identities:
        cmd.extend(["-i", str(identity)])
    cmd.append(str(source))
    proc = subprocess.run(cmd, capture_output=True, check=False, timeout=30)
    if proc.returncode != 0:
        detail = proc.stderr.decode(errors="replace").strip()
        raise DecryptionError(detail or f"could not decrypt {source}")
    return proc.stdout
