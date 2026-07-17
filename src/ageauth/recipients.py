from __future__ import annotations

import base64
import re
import shutil
import subprocess
from pathlib import Path

AGE_RECIPIENT_RE = re.compile(r"^age1[023456789acdefghjklmnpqrstuvwxyz]{58}$")
SSH_PUBLIC_KEY_PREFIXES = (
    "ssh-ed25519 ",
    "ssh-rsa ",
    "ecdsa-sha2-nistp256 ",
    "ecdsa-sha2-nistp384 ",
    "ecdsa-sha2-nistp521 ",
)


class RecipientError(RuntimeError):
    pass


def validate_age_recipient(recipient: str) -> bool:
    normalized = recipient.strip()
    return bool(AGE_RECIPIENT_RE.fullmatch(normalized)) or _validate_ssh_recipient(
        normalized
    )


def _validate_ssh_recipient(recipient: str) -> bool:
    parts = recipient.split()
    if len(parts) != 2 or parts[0] not in {"ssh-ed25519", "ssh-rsa"}:
        return False
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except (ValueError, TypeError):
        return False
    if len(blob) < 4:
        return False
    name_length = int.from_bytes(blob[:4], "big")
    name_end = 4 + name_length
    if blob[4:name_end] != parts[0].encode():
        return False
    if parts[0] == "ssh-ed25519":
        return len(blob) == name_end + 4 + 32 and int.from_bytes(
            blob[name_end : name_end + 4], "big"
        ) == 32

    # RSA blobs contain two length-prefixed mpints: exponent and modulus.
    cursor = name_end
    for _field in range(2):
        if cursor + 4 > len(blob):
            return False
        field_length = int.from_bytes(blob[cursor : cursor + 4], "big")
        cursor += 4 + field_length
        if field_length == 0 or cursor > len(blob):
            return False
    return cursor == len(blob)


def validate_recipients(recipients: list[str]) -> list[str]:
    errors = []
    for recipient in recipients:
        if not validate_age_recipient(recipient):
            errors.append(recipient)
    return errors


def ssh_pubkey_to_age(pubkey: str) -> str:
    if not pubkey.startswith(SSH_PUBLIC_KEY_PREFIXES):
        raise RecipientError("input does not look like an SSH public key")
    if shutil.which("ssh-to-age") is None:
        raise RecipientError("ssh-to-age binary not found on PATH")
    proc = subprocess.run(
        ["ssh-to-age"], input=pubkey, text=True, capture_output=True, check=False, timeout=10
    )
    if proc.returncode != 0:
        raise RecipientError(proc.stderr.strip() or "ssh-to-age failed")
    recipient = proc.stdout.strip()
    if not validate_age_recipient(recipient):
        raise RecipientError(f"ssh-to-age returned invalid recipient: {recipient!r}")
    return recipient


def ssh_pubkey_file_to_age(path: Path) -> str:
    if not path.exists() or not path.is_file():
        raise RecipientError(f"SSH public key file not found: {path}")
    return ssh_pubkey_to_age(path.read_text().strip())


def scan_ssh_host_key(host: str, timeout: int = 5) -> str:
    proc = subprocess.run(
        ["ssh-keyscan", "-T", str(timeout), "-t", "ed25519", host],
        text=True,
        capture_output=True,
        check=False,
        timeout=timeout + 2,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        detail = proc.stderr.strip() or proc.stdout.strip() or "no key returned"
        raise RecipientError(f"ssh-keyscan failed for {host}: {detail}")
    for line in proc.stdout.splitlines():
        parts = line.strip().split()
        if len(parts) >= 3 and parts[1] == "ssh-ed25519":
            return ssh_pubkey_to_age(" ".join(parts[1:3]))
    raise RecipientError(f"ssh-keyscan returned no ed25519 key for {host}")
