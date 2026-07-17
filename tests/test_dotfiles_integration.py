from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ageauth.cli import app
from ageauth.crypto import encrypt_bytes

runner = CliRunner()

VALID_RECIPIENT = "age1zsmmghjz6g6leprhe03dj7jqd0fhm4qmvw67k7eucm3709fahduqn2nvrl"


def test_rendered_ageauth_module_can_be_imported_by_host_default(tmp_path: Path) -> None:
    root = tmp_path / "nixos"
    (root / "hosts" / "worker").mkdir(parents=True)
    default_nix = root / "hosts" / "worker" / "default.nix"
    default_nix.write_text("{ imports = [ ./host.nix ]; }\n")
    manifest = root / "secrets" / "ageauth.yaml"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(
        f"""
root: ..
age_dir: secrets/age
hosts:
  worker:
    recipients: [{VALID_RECIPIENT}]
    profiles: [ai-worker]
    nix_file: hosts/worker/age-secrets.nix
profiles:
  ai-worker:
    cli: [gh]
secrets:
  gh:
    adapter: gh
    type: file
    target: /home/operator/.config/gh/hosts.yml
    owner: operator
    group: users
    mode: "0600"
    age_path: users/operator/gh-hosts-yml.age
""".strip()
    )

    result = runner.invoke(
        app, ["render", "--host", "worker", "--manifest", str(manifest), "--patch-host-import"]
    )

    assert result.exit_code == 0, result.output
    assert (root / "hosts" / "worker" / "age-secrets.nix").exists()
    assert "./age-secrets.nix" in default_nix.read_text()


def test_verify_exits_nonzero_for_invalid_recipients(tmp_path: Path) -> None:
    manifest = tmp_path / "nixos" / "secrets" / "ageauth.yaml"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(
        """
root: ..
hosts:
  worker:
    recipients: [not-an-age-recipient]
    profiles: []
secrets: {}
""".strip()
    )

    result = runner.invoke(app, ["verify", "--host", "worker", "--manifest", str(manifest)])

    assert result.exit_code != 0
    assert "invalid recipients" in result.output


@pytest.mark.skipif(
    shutil.which("age-keygen") is None or shutil.which("age") is None,
    reason="age tools unavailable",
)
def test_verify_decrypts_and_rejects_placeholder_content(tmp_path: Path) -> None:
    root = tmp_path / "nixos"
    identity = tmp_path / "identity.txt"
    generated = subprocess.run(
        ["age-keygen", "-o", str(identity)], text=True, capture_output=True, check=True
    )
    recipient = next(
        line.split(":", 1)[1].strip()
        for line in generated.stderr.splitlines()
        if "Public key:" in line
    )
    manifest = root / "secrets" / "ageauth.yaml"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(
        f"""
root: ..
age_dir: secrets/age
hosts:
  worker:
    recipients: [{recipient}]
    profiles: [worker]
profiles:
  worker:
    services: [service-env]
secrets:
  service-env:
    adapter: env_file
    type: service_env
    service: example
    required_keys: [API_TOKEN]
    age_path: services/example/env.age
""".strip()
    )
    encrypted = root / "secrets" / "age" / "services" / "example" / "env.age"
    encrypt_bytes(b"API_TOKEN=replace_with_real_token\n", encrypted, [recipient])

    result = runner.invoke(
        app,
        [
            "verify",
            "--host",
            "worker",
            "--manifest",
            str(manifest),
            "--identity",
            str(identity),
        ],
    )

    assert result.exit_code != 0
    assert "invalid encrypted secret contents" in result.output
    assert "placeholder" in result.output
