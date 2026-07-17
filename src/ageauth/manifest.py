from __future__ import annotations

from pathlib import Path

import yaml

from .models import Manifest, SecretConfig, SecretType


class ManifestError(ValueError):
    pass


DEFAULT_MANIFEST = Manifest(
    root="..",
    age_dir="secrets/age",
    hosts={
        "worker": {
            "user": "operator",
            "recipients": [],
            "profiles": ["ai-worker"],
            "nix_file": "hosts/worker/age-secrets.nix",
        }
    },
    profiles={
        "ai-worker": {
            "cli": ["gh", "huggingface", "docker", "npm", "cargo"],
            "services": ["hermes-env", "service-env"],
        }
    },
    secrets={
        "gh": SecretConfig(
            adapter="gh",
            type=SecretType.file,
            target="/home/operator/.config/gh/hosts.yml",
            owner="operator",
            group="users",
            mode="0600",
            age_path="users/operator/gh-hosts-yml.age",
        ),
        "huggingface": SecretConfig(
            adapter="huggingface",
            type=SecretType.file,
            target="/home/operator/.cache/huggingface/token",
            owner="operator",
            group="users",
            mode="0600",
            age_path="users/operator/huggingface-token.age",
        ),
        "docker": SecretConfig(
            adapter="docker",
            type=SecretType.file,
            target="/home/operator/.docker/config.json",
            owner="operator",
            group="users",
            mode="0600",
            age_path="hosts/worker/docker-config-json.age",
        ),
        "npm": SecretConfig(
            adapter="npm",
            type=SecretType.file,
            target="/home/operator/.npmrc",
            owner="operator",
            group="users",
            mode="0600",
            age_path="users/operator/npmrc.age",
        ),
        "cargo": SecretConfig(
            adapter="cargo",
            type=SecretType.file,
            target="/home/operator/.cargo/credentials.toml",
            owner="operator",
            group="users",
            mode="0600",
            age_path="users/operator/cargo-credentials-toml.age",
        ),
        "hermes-env": SecretConfig(
            adapter="hermes_env",
            type=SecretType.service_env,
            owner="operator",
            group="users",
            mode="0400",
            service="hermes-agent",
            age_path="services/hermes/env.age",
        ),
        "service-env": SecretConfig(
            adapter="env_file",
            type=SecretType.service_env,
            owner="example-service",
            group="example-service",
            mode="0400",
            service="example-service",
            age_path="services/example/env.age",
        ),
    },
)


def load_manifest(path: Path) -> Manifest:
    data = yaml.safe_load(path.read_text())
    if data is None:
        data = {}
    manifest = Manifest.model_validate(data)
    validate_manifest(manifest)
    return manifest


def validate_manifest(manifest: Manifest) -> None:
    errors: list[str] = []
    for host_name, host_cfg in manifest.hosts.items():
        for profile_name in host_cfg.profiles:
            if profile_name not in manifest.profiles:
                errors.append(f"host {host_name!r} references unknown profile {profile_name!r}")

    for profile_name, profile in manifest.profiles.items():
        for secret_name in [*profile.cli, *profile.services]:
            if secret_name not in manifest.secrets:
                errors.append(f"profile {profile_name!r} references unknown secret {secret_name!r}")

    for secret_name, cfg in manifest.secrets.items():
        if cfg.type is SecretType.file and not cfg.target:
            errors.append(f"file secret {secret_name!r} must set target")
        if cfg.type is SecretType.service_env and not cfg.service:
            errors.append(f"service_env secret {secret_name!r} must set service")
        if cfg.adapter == "env_key" and (not cfg.source_key or not cfg.target_key):
            errors.append(f"env_key secret {secret_name!r} must set source_key and target_key")
        for key in [
            *cfg.required_keys,
            *([cfg.source_key] if cfg.source_key else []),
            *([cfg.target_key] if cfg.target_key else []),
        ]:
            if not key or not key.replace("_", "a").isalnum() or key[0].isdigit():
                errors.append(f"secret {secret_name!r} has invalid environment key {key!r}")
        if cfg.mode and not _valid_mode(cfg.mode):
            errors.append(
                f"secret {secret_name!r} has invalid mode {cfg.mode!r}; expected 3-4 octal digits"
            )
        if cfg.age_path:
            try:
                _validate_relative_path(cfg.age_path, f"secret {secret_name!r} age_path")
            except ManifestError as exc:
                errors.append(str(exc))

    if errors:
        raise ManifestError("invalid ageauth manifest:\n  - " + "\n  - ".join(errors))


def write_manifest(path: Path, manifest: Manifest) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = manifest.model_dump(mode="json", exclude_none=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False))


def add_host_recipient(path: Path, host: str, recipient: str) -> bool:
    manifest = load_manifest(path)
    if host not in manifest.hosts:
        known = ", ".join(sorted(manifest.hosts))
        raise KeyError(f"unknown host {host!r}; known hosts: {known}")
    recipients = manifest.hosts[host].recipients
    if recipient in recipients:
        return False
    recipients.append(recipient)
    write_manifest(path, manifest)
    return True


def write_default_manifest(path: Path) -> None:
    write_manifest(path, DEFAULT_MANIFEST)


def manifest_root(manifest_path: Path, manifest: Manifest) -> Path:
    root = Path(manifest.root)
    if root.is_absolute():
        return root
    return (manifest_path.parent / root).resolve()


def selected_secret_names(
    manifest: Manifest, host: str, explicit: list[str] | None = None
) -> list[str]:
    if explicit:
        missing = [name for name in explicit if name not in manifest.secrets]
        if missing:
            known = ", ".join(sorted(manifest.secrets))
            raise ManifestError(
                f"unknown secret name(s): {', '.join(missing)}; known secrets: {known}"
            )
        return explicit
    host_cfg = manifest.hosts[host]
    names: list[str] = []
    for profile_name in host_cfg.profiles:
        profile = manifest.profiles.get(profile_name)
        if not profile:
            raise ManifestError(f"host {host!r} references unknown profile {profile_name!r}")
        names.extend(profile.cli)
        names.extend(profile.services)
    selected = list(dict.fromkeys(names))
    missing = [name for name in selected if name not in manifest.secrets]
    if missing:
        raise ManifestError(f"profile selection references unknown secret(s): {', '.join(missing)}")
    return selected


def _valid_mode(mode: str) -> bool:
    return len(mode) in {3, 4} and all(ch in "01234567" for ch in mode)


def _validate_relative_path(raw: str, label: str) -> None:
    rendered = raw.replace("{host}", "host").replace("{name}", "name")
    path = Path(rendered)
    if path.is_absolute():
        raise ManifestError(f"{label} must be relative, got absolute path {raw!r}")
    if any(part == ".." for part in path.parts):
        raise ManifestError(f"{label} must not contain '..': {raw!r}")
