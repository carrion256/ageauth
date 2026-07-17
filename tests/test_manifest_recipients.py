from __future__ import annotations

from pathlib import Path

from ageauth.manifest import add_host_recipient, load_manifest

VALID_A = "age1zsmmghjz6g6leprhe03dj7jqd0fhm4qmvw67k7eucm3709fahduqn2nvrl"
VALID_B = "age15jf7rzmcqf20yq6wlcxdysuq4z0rwf6n9nf2rzvxdt9t8j480qwqnyffdz"


def write_manifest(path: Path) -> None:
    path.parent.mkdir(parents=True)
    path.write_text(
        """
root: ..
hosts:
  worker:
    recipients:
      - age1zsmmghjz6g6leprhe03dj7jqd0fhm4qmvw67k7eucm3709fahduqn2nvrl
    profiles: []
secrets: {}
""".strip()
    )


def test_add_host_recipient_appends_new_recipient(tmp_path: Path) -> None:
    manifest = tmp_path / "nixos" / "secrets" / "ageauth.yaml"
    write_manifest(manifest)

    changed = add_host_recipient(manifest, "worker", VALID_B)

    assert changed is True
    loaded = load_manifest(manifest)
    assert loaded.hosts["worker"].recipients == [VALID_A, VALID_B]


def test_add_host_recipient_is_idempotent(tmp_path: Path) -> None:
    manifest = tmp_path / "nixos" / "secrets" / "ageauth.yaml"
    write_manifest(manifest)

    changed = add_host_recipient(manifest, "worker", VALID_A)

    assert changed is False
    loaded = load_manifest(manifest)
    assert loaded.hosts["worker"].recipients == [VALID_A]
