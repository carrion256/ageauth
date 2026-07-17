from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from ageauth.cli import _readable_identity_paths, app
from ageauth.manifest import ManifestError, load_manifest
from ageauth.nix import render_host_secrets

runner = CliRunner()
VALID_RECIPIENT = "age1zsmmghjz6g6leprhe03dj7jqd0fhm4qmvw67k7eucm3709fahduqn2nvrl"


def _write_manifest(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body.strip())


def test_identity_discovery_skips_unreadable_files(tmp_path: Path) -> None:
    readable = tmp_path / "readable-identity"
    readable.write_text("identity")
    unreadable = tmp_path / "unreadable-identity"
    unreadable.write_text("identity")
    unreadable.chmod(0)

    assert _readable_identity_paths([readable, unreadable]) == [readable]


def test_manifest_rejects_unknown_profile_secret_and_bad_age_path(tmp_path: Path) -> None:
    manifest = tmp_path / "nixos" / "secrets" / "ageauth.yaml"
    _write_manifest(
        manifest,
        """
root: ..
hosts:
  worker:
    profiles: [missing-profile]
profiles:
  ai-worker:
    cli: [missing-secret]
secrets:
  gh:
    adapter: gh
    type: file
    target: /home/operator/.config/gh/hosts.yml
    mode: "0888"
    age_path: ../escape.age
""",
    )

    with pytest.raises(ManifestError) as exc:
        load_manifest(manifest)

    message = str(exc.value)
    assert "unknown profile 'missing-profile'" in message
    assert "unknown secret 'missing-secret'" in message
    assert "invalid mode '0888'" in message
    assert "must not contain '..'" in message


def test_cli_reports_unknown_explicit_secret_without_traceback(tmp_path: Path) -> None:
    manifest = tmp_path / "nixos" / "secrets" / "ageauth.yaml"
    result = runner.invoke(app, ["init", "--manifest", str(manifest)])
    assert result.exit_code == 0, result.output

    result = runner.invoke(
        app,
        ["plan", "--host", "worker", "--manifest", str(manifest), "missing-secret"],
    )

    assert result.exit_code != 0
    assert "unknown secret name(s): missing-secret" in result.output
    assert "Traceback" not in result.output


def test_render_escapes_nix_strings(tmp_path: Path) -> None:
    root = tmp_path / "nixos"
    manifest_path = root / "secrets" / "ageauth.yaml"
    _write_manifest(
        manifest_path,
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
    cli: [weird_secret]
secrets:
  weird_secret:
    adapter: gh
    type: file
    target: '/home/operator/a"b/${{bad}}'
    owner: 'co"mmon'
    group: users
    mode: "0600"
    age_path: users/operator/weird.age
""",
    )

    rendered = render_host_secrets(load_manifest(manifest_path), manifest_path, "worker")

    assert "age.secrets.weird-secret" in rendered
    assert 'owner = "co\\"mmon";' in rendered
    assert 'path = "/home/operator/a\\"b/\\${bad}";' in rendered
