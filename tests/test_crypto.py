from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from ageauth.crypto import decrypt_bytes, encrypt_bytes


@pytest.mark.skipif(
    shutil.which("age-keygen") is None or shutil.which("age") is None,
    reason="age tools unavailable",
)
def test_encrypt_bytes_roundtrip(tmp_path: Path) -> None:
    identity = tmp_path / "identity.txt"
    proc = subprocess.run(
        ["age-keygen", "-o", str(identity)], text=True, capture_output=True, check=True
    )
    recipient = next(
        line.split(":", 1)[1].strip() for line in proc.stderr.splitlines() if "Public key:" in line
    )

    encrypted = tmp_path / "secret.age"
    encrypt_bytes(b"unit test payload\n", encrypted, [recipient])

    decrypted = subprocess.run(
        ["age", "-d", "-i", str(identity), str(encrypted)], capture_output=True, check=True
    )
    assert decrypted.stdout == b"unit test payload\n"
    assert decrypt_bytes(encrypted, [identity]) == b"unit test payload\n"


@pytest.mark.skipif(
    shutil.which("ssh-keygen") is None or shutil.which("age") is None,
    reason="SSH and age tools unavailable",
)
def test_encrypt_bytes_roundtrip_with_ssh_recipient(tmp_path: Path) -> None:
    identity = tmp_path / "ssh-identity"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(identity)],
        capture_output=True,
        check=True,
    )
    recipient = identity.with_suffix(".pub").read_text().strip().rsplit(" ", 1)[0]

    encrypted = tmp_path / "ssh-secret.age"
    encrypt_bytes(b"ssh protected\n", encrypted, [recipient])

    assert decrypt_bytes(encrypted, [identity]) == b"ssh protected\n"
