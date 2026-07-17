from __future__ import annotations

import os
from abc import ABC, abstractmethod
from pathlib import Path

from .models import FoundSecret, SecretConfig


class Adapter(ABC):
    name: str

    @abstractmethod
    def candidates(self, cfg: SecretConfig, source_home: Path) -> list[Path]:
        raise NotImplementedError

    def collect(self, secret_name: str, cfg: SecretConfig, source_home: Path) -> FoundSecret | None:
        for candidate in self.candidates(cfg, source_home):
            path = candidate.expanduser()
            if path.exists() and path.is_file() and path.stat().st_size > 0:
                return FoundSecret(
                    name=secret_name,
                    adapter=cfg.adapter,
                    type=cfg.type,
                    source=path,
                    target=cfg.target,
                    owner=cfg.owner,
                    group=cfg.group,
                    mode=cfg.mode,
                    size=path.stat().st_size,
                )
        return None

    def payload(self, found: FoundSecret, cfg: SecretConfig) -> bytes:
        return found.source.read_bytes()


class StaticPathAdapter(Adapter):
    name = "static"
    default_paths: tuple[str, ...] = ()

    def candidates(self, cfg: SecretConfig, source_home: Path) -> list[Path]:
        paths = [cfg.source] if cfg.source else list(self.default_paths)
        return [_expand_source_path(p, source_home) for p in paths if p]


class GhAdapter(StaticPathAdapter):
    name = "gh"
    default_paths = ("~/.config/gh/hosts.yml",)


class HuggingFaceAdapter(StaticPathAdapter):
    name = "huggingface"
    default_paths = ("~/.cache/huggingface/token",)


class DockerAdapter(StaticPathAdapter):
    name = "docker"
    default_paths = ("~/.docker/config.json",)


class NpmAdapter(StaticPathAdapter):
    name = "npm"
    default_paths = ("~/.npmrc",)


class CargoAdapter(StaticPathAdapter):
    name = "cargo"
    default_paths = ("~/.cargo/credentials.toml", "~/.cargo/credentials")


class NetrcAdapter(StaticPathAdapter):
    name = "netrc"
    default_paths = ("~/.netrc",)


class HermesEnvAdapter(StaticPathAdapter):
    name = "hermes_env"
    default_paths = ("~/.hermes/.env",)


class EnvFileAdapter(StaticPathAdapter):
    name = "env_file"
    default_paths = ()


class EnvKeyAdapter(StaticPathAdapter):
    """Extract one assignment from a larger env file without copying unrelated secrets."""

    name = "env_key"
    default_paths = ()

    def payload(self, found: FoundSecret, cfg: SecretConfig) -> bytes:
        if not cfg.source_key or not cfg.target_key:
            raise ValueError("env_key adapter requires source_key and target_key")
        assignments = _parse_env_assignments(found.source.read_text())
        value = assignments.get(cfg.source_key)
        if value is None:
            raise ValueError(f"source environment key {cfg.source_key!r} is missing")
        if "\n" in value or "\r" in value:
            raise ValueError(f"source environment key {cfg.source_key!r} contains a newline")
        return f"{cfg.target_key}={value}\n".encode()


ADAPTERS: dict[str, Adapter] = {
    adapter.name: adapter
    for adapter in [
        GhAdapter(),
        HuggingFaceAdapter(),
        DockerAdapter(),
        NpmAdapter(),
        CargoAdapter(),
        NetrcAdapter(),
        HermesEnvAdapter(),
        EnvFileAdapter(),
        EnvKeyAdapter(),
    ]
}


def _parse_env_assignments(text: str) -> dict[str, str]:
    assignments: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line.removeprefix("export ").lstrip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        assignments[key] = value
    return assignments


def _expand_source_path(raw: str, source_home: Path) -> Path:
    if raw.startswith("~/"):
        return source_home / raw[2:]
    expanded = os.path.expandvars(raw)
    path = Path(expanded)
    if path.is_absolute():
        return path
    return source_home / path


def get_adapter(name: str) -> Adapter:
    try:
        return ADAPTERS[name]
    except KeyError as exc:
        known = ", ".join(sorted(ADAPTERS))
        raise ValueError(f"unknown adapter {name!r}; known adapters: {known}") from exc
