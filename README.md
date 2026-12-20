# ageauth

`ageauth` is a narrow bridge from centrally-authenticated CLI state on a trusted orchestrator into deployable NixOS secrets.

Goal:

```text
interactive auth once on a trusted orchestrator
→ adapter-normalized secret payloads
→ age-encrypted files in dotfiles
→ generated Nix declarations
→ Colmena pushes everywhere
```

It is **not** a password manager, vault, daemon, or web service.

## MVP commands

```bash
ageauth scan --manifest ~/infra/nixos/secrets/ageauth.yaml
ageauth plan --host worker --manifest ~/infra/nixos/secrets/ageauth.yaml
ageauth ingest --host worker gh huggingface docker --manifest ~/infra/nixos/secrets/ageauth.yaml
ageauth env --host worker --name service-env --src ./service.env --service example-service --manifest ~/infra/nixos/secrets/ageauth.yaml
ageauth render --host worker --manifest ~/infra/nixos/secrets/ageauth.yaml
ageauth verify --host worker --identity ~/.config/age/keys.txt --manifest ~/infra/nixos/secrets/ageauth.yaml
```

## Safety posture

- crypto is delegated to `age`; Python does not implement encryption
- plaintext is written only to temporary files under `0700` tempdirs
- output previews are redacted
- generated Nix uses explicit owner/group/mode/path declarations
- ingestion validates plaintext before encryption; verification decrypts every
  selected artifact and applies the same validation again
- GitHub and Docker adapters validate their native YAML/JSON schemas, service
  env files enforce manifest-declared `required_keys`, and placeholder values
  fail closed
- `verify --identity` accepts native age identities or OpenSSH Ed25519 private
  keys; OpenSSH keys are converted only inside a mode-`0600` temporary file

## License

`ageauth` is licensed under the
[MIT + NO CLAUDE License (MITNC-1.0)](https://github.com/the-shop/mitnc/blob/main/LICENSE).
See [LICENSE](LICENSE).

See [SECURITY.md](SECURITY.md) for private vulnerability reporting and
credential-exposure guidance.
