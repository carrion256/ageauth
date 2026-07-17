from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field


class SecretType(str, Enum):
    file = "file"
    env_file = "env_file"
    service_env = "service_env"
    value = "value"


class HostConfig(BaseModel):
    user: str = "operator"
    recipients: list[str] = Field(default_factory=list)
    profiles: list[str] = Field(default_factory=list)
    nix_file: str | None = None


class ProfileConfig(BaseModel):
    cli: list[str] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)


class SecretConfig(BaseModel):
    adapter: str
    type: SecretType
    target: str | None = None
    owner: str = "operator"
    group: str = "users"
    mode: str = "0600"
    service: str | None = None
    source: str | None = None
    age_path: str | None = None
    source_key: str | None = None
    target_key: str | None = None
    required_keys: list[str] = Field(default_factory=list)


class Manifest(BaseModel):
    root: str = ".."
    age_dir: str = "secrets/age"
    hosts: dict[str, HostConfig] = Field(default_factory=dict)
    profiles: dict[str, ProfileConfig] = Field(default_factory=dict)
    secrets: dict[str, SecretConfig] = Field(default_factory=dict)


class FoundSecret(BaseModel):
    name: str
    adapter: str
    type: SecretType
    source: Path
    target: str | None
    owner: str
    group: str
    mode: str
    size: int
    present: bool = True


class PlannedSecret(BaseModel):
    name: str
    action: Literal["ingest", "missing", "configured"]
    type: SecretType
    source: str | None = None
    target: str | None = None
    age_path: str
    owner: str
    group: str
    mode: str
