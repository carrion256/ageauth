from __future__ import annotations

import shutil
import subprocess

from ageauth.recipients import RecipientError, scan_ssh_host_key


class Completed:
    def __init__(self, returncode: int, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def test_scan_ssh_host_key_converts_keyscan_output(monkeypatch) -> None:
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[0] == "ssh-keyscan":
            return Completed(
                0,
                "example ssh-ed25519 "
                "AAAAC3NzaC1lZDI1NTE5AAAAILa9PIgXw//rLOtggN9+9u8cMwvCwlSoku/xTx5xS6b1\n",
            )
        if cmd[0] == "ssh-to-age":
            return Completed(
                0,
                "age1zsmmghjz6g6leprhe03dj7jqd0fhm4qmvw67k7eucm3709fahduqn2nvrl\n",
            )
        raise AssertionError(cmd)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(
        shutil, "which", lambda name: "/fake/ssh-to-age" if name == "ssh-to-age" else None
    )

    assert (
        scan_ssh_host_key("example")
        == "age1zsmmghjz6g6leprhe03dj7jqd0fhm4qmvw67k7eucm3709fahduqn2nvrl"
    )
    assert calls[0][:4] == ["ssh-keyscan", "-T", "5", "-t"]


def test_scan_ssh_host_key_errors_when_no_key(monkeypatch) -> None:
    def fake_run(cmd, **kwargs):
        return Completed(1, "", "getaddrinfo nope")

    monkeypatch.setattr(subprocess, "run", fake_run)

    try:
        scan_ssh_host_key("nope")
    except RecipientError as exc:
        assert "ssh-keyscan failed" in str(exc)
    else:
        raise AssertionError("expected RecipientError")
