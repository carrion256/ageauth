from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from ageauth.cli import app

runner = CliRunner()


def test_init_plan_and_render(tmp_path: Path) -> None:
    manifest = tmp_path / "nixos" / "secrets" / "ageauth.yaml"
    result = runner.invoke(app, ["init", "--manifest", str(manifest)])
    assert result.exit_code == 0, result.output

    home = tmp_path / "home" / "operator"
    gh_dir = home / ".config" / "gh"
    gh_dir.mkdir(parents=True)
    (gh_dir / "hosts.yml").write_text("github.com:\n  oauth_token: unit-test-value\n")

    result = runner.invoke(
        app,
        ["plan", "--host", "worker", "--manifest", str(manifest), "--source", str(home)],
    )
    assert result.exit_code == 0, result.output
    assert "gh" in result.output
    assert "ingest" in result.output

    result = runner.invoke(app, ["render", "--host", "worker", "--manifest", str(manifest)])
    assert result.exit_code == 0, result.output
    rendered = tmp_path / "nixos" / "hosts" / "worker" / "age-secrets.nix"
    assert rendered.exists()
    text = rendered.read_text()
    assert "age.secrets.gh" in text
    assert "/home/operator/.config/gh/hosts.yml" in text
