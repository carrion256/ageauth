from __future__ import annotations

import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path


class SourceSpecError(ValueError):
    pass


@dataclass(frozen=True)
class SourceSpec:
    kind: str
    home: str
    host: str | None = None

    @property
    def is_remote(self) -> bool:
        return self.kind == "ssh"


def parse_source(raw: str) -> SourceSpec:
    if raw.startswith("ssh://"):
        rest = raw.removeprefix("ssh://")
        if ":" not in rest:
            raise SourceSpecError("ssh source must look like ssh://host:/absolute/home")
        host, home = rest.split(":", 1)
        if not host:
            raise SourceSpecError("ssh source host is empty")
        if not home.startswith("/"):
            raise SourceSpecError("ssh source home must be absolute")
        return SourceSpec(kind="ssh", host=host, home=home)
    return SourceSpec(kind="local", home=str(Path(raw).expanduser()))


def materialize_source(spec: SourceSpec) -> tuple[Path, tempfile.TemporaryDirectory[str] | None]:
    """Return a local source-home Path. Remote sources are copied to a tempdir via rsync/ssh.

    Caller owns the returned TemporaryDirectory and must clean it up.
    """
    if not spec.is_remote:
        return Path(spec.home).expanduser(), None
    if not spec.host:
        raise SourceSpecError("remote source missing host")
    if shutil.which("rsync") is None:
        raise SourceSpecError("rsync is required for ssh sources")
    tmp = tempfile.TemporaryDirectory(prefix="ageauth-source-")
    dest = Path(tmp.name) / "home"
    dest.mkdir(parents=True, exist_ok=True)
    src = f"{spec.host}:{spec.home.rstrip('/')}/"
    proc = subprocess.run(
        ["rsync", "-a", "--safe-links", src, f"{dest}/"],
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )
    if proc.returncode != 0:
        tmp.cleanup()
        raise SourceSpecError(proc.stderr.strip() or f"failed to copy remote source {src}")
    return dest, tmp
