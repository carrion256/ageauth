from __future__ import annotations

from pathlib import Path

from ageauth.manifest import load_manifest
from ageauth.nix import render_host_secrets


def test_render_host_secrets_uses_agenix_and_relative_paths(tmp_path: Path) -> None:
    root = tmp_path / "nixos"
    manifest_path = root / "secrets" / "ageauth.yaml"
    manifest_path.parent.mkdir(parents=True)
    manifest_path.write_text(
        """
root: ..
age_dir: secrets/age
hosts:
  worker:
    recipients:
      - age1zsmmghjz6g6leprhe03dj7jqd0fhm4qmvw67k7eucm3709fahduqn2nvrl
    profiles: [ai-worker]
    nix_file: hosts/worker/age-secrets.nix
profiles:
  ai-worker:
    cli: [gh]
    services: [service-env]
secrets:
  gh:
    adapter: gh
    type: file
    target: /home/operator/.config/gh/hosts.yml
    owner: operator
    group: users
    mode: "0600"
    age_path: users/operator/gh-hosts-yml.age
  service-env:
    adapter: env_file
    type: service_env
    owner: example-service
    group: example-service
    mode: "0400"
    service: example-service
    age_path: services/example/env.age
""".strip()
    )

    manifest = load_manifest(manifest_path)
    rendered = render_host_secrets(manifest, manifest_path, "worker")

    assert "age.identityPaths" in rendered
    assert "age.secrets.gh" in rendered
    assert 'path = "/home/operator/.config/gh/hosts.yml";' in rendered
    assert "age.secrets.service-env" in rendered
    assert "path =" not in rendered.split("age.secrets.service-env", 1)[1]
    assert "file = ../../secrets/age/users/operator/gh-hosts-yml.age;" in rendered
    assert "file = ../../secrets/age/services/example/env.age;" in rendered
