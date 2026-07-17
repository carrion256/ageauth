from __future__ import annotations

import json

import pytest

from ageauth.adapters import get_adapter
from ageauth.models import SecretConfig, SecretType
from ageauth.validation import SecretValidationError, require_valid_secret_payload


def config(adapter: str, secret_type: SecretType = SecretType.file, **kwargs) -> SecretConfig:
    return SecretConfig(adapter=adapter, type=secret_type, **kwargs)


def test_github_yaml_requires_real_oauth_token() -> None:
    cfg = config("gh")
    require_valid_secret_payload(
        "gh", cfg, b"github.com:\n  user: operator\n  oauth_token: unit-test-value\n"
    )

    with pytest.raises(SecretValidationError, match="placeholder"):
        require_valid_secret_payload(
            "gh", cfg, b"github.com:\n  user: operator\n  oauth_token: <replace me>\n"
        )


def test_docker_json_requires_auth_material() -> None:
    cfg = config("docker")
    payload = json.dumps({"auths": {"ghcr.io": {"auth": "dTph"}}}).encode()
    require_valid_secret_payload("docker", cfg, payload)

    with pytest.raises(SecretValidationError, match="no credential"):
        require_valid_secret_payload("docker", cfg, b'{"auths":{"ghcr.io":{}}}')

    placeholder = json.dumps({"auths": {"ghcr.io": {"identitytoken": "placeholder"}}})
    with pytest.raises(SecretValidationError, match="placeholder"):
        require_valid_secret_payload("docker", cfg, placeholder.encode())


def test_environment_requires_keys_and_rejects_placeholders() -> None:
    cfg = config(
        "env_file",
        SecretType.service_env,
        service="example",
        required_keys=["API_TOKEN", "DATABASE_PASSWORD"],
    )
    require_valid_secret_payload(
        "example", cfg, b"API_TOKEN=unit-test-value\nDATABASE_PASSWORD=fixture-value\n"
    )

    with pytest.raises(SecretValidationError) as exc:
        require_valid_secret_payload(
            "example", cfg, b"API_TOKEN=replace_with_real_token\nOPTIONAL=value\n"
        )
    message = str(exc.value)
    assert "API_TOKEN" in message
    assert "DATABASE_PASSWORD" in message

    with pytest.raises(SecretValidationError, match="placeholder field"):
        require_valid_secret_payload("example", cfg, b"PLACEHOLDER=1\n")

    with pytest.raises(SecretValidationError, match="no assignments"):
        require_valid_secret_payload("example", cfg, b"# placeholder\n")


def test_env_key_adapter_contract_is_validated_by_manifest(tmp_path) -> None:
    from ageauth.manifest import ManifestError, load_manifest

    manifest = tmp_path / "ageauth.yaml"
    manifest.write_text(
        """
hosts:
  worker:
    profiles: []
secrets:
  zai:
    adapter: env_key
    type: service_env
    service: mcpo
""".strip()
    )

    with pytest.raises(ManifestError, match="source_key and target_key"):
        load_manifest(manifest)


def test_env_key_adapter_extracts_only_the_selected_key(tmp_path) -> None:
    source = tmp_path / ".env"
    source.write_text("SOURCE_API_KEY=unit-test-value\nUNRELATED_VALUE=fixture-value\n")
    cfg = config(
        "env_key",
        SecretType.service_env,
        service="mcpo",
        source=str(source),
        source_key="SOURCE_API_KEY",
        target_key="TARGET_API_KEY",
        required_keys=["TARGET_API_KEY"],
    )
    adapter = get_adapter("env_key")
    found = adapter.collect("example-key-env", cfg, tmp_path)

    assert found is not None
    assert adapter.payload(found, cfg) == b"TARGET_API_KEY=unit-test-value\n"
