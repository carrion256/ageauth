from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from ageauth.cli import app
from ageauth.manifest import load_manifest

runner = CliRunner()
VALID_RECIPIENT = "age15jf7rzmcqf20yq6wlcxdysuq4z0rwf6n9nf2rzvxdt9t8j480qwqnyffdz"


def test_recipients_add_appends_literal_recipient(tmp_path: Path) -> None:
    manifest = tmp_path / "nixos" / "secrets" / "ageauth.yaml"
    result = runner.invoke(app, ["init", "--manifest", str(manifest)])
    assert result.exit_code == 0, result.output

    result = runner.invoke(
        app,
        [
            "recipients",
            "--manifest",
            str(manifest),
            "--host",
            "worker",
            "--add",
            VALID_RECIPIENT,
        ],
    )

    assert result.exit_code == 0, result.output
    assert "added" in result.output
    loaded = load_manifest(manifest)
    assert loaded.hosts["worker"].recipients == [VALID_RECIPIENT]


def test_recipients_add_rejects_invalid_literal(tmp_path: Path) -> None:
    manifest = tmp_path / "nixos" / "secrets" / "ageauth.yaml"
    runner.invoke(app, ["init", "--manifest", str(manifest)])

    result = runner.invoke(
        app,
        ["recipients", "--manifest", str(manifest), "--host", "worker", "--add", "bad"],
    )

    assert result.exit_code != 0
    assert "invalid age recipient" in result.output
