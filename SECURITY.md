# Security policy

## Reporting a vulnerability

Please report security issues privately through this repository's GitHub
Security Advisories. Do not open a public issue for a suspected vulnerability
or accidental credential disclosure.

Include the affected version or commit, reproduction steps, impact, and any
suggested mitigation. Avoid attaching live credentials or decrypted secret
payloads; use synthetic fixtures wherever possible.

## Credential exposure

If a real credential is ever committed, rotate or revoke it immediately. Git
history rewriting and secret-scanner allowlists do not make an exposed
credential safe again.

This repository must not contain deployment manifests, encrypted secret
artifacts, private age identities, SSH private keys, CLI auth state, or service
environment files. Public-key fixtures must be generated solely for tests and
must not identify deployed infrastructure.

## Supported versions

Security fixes are applied to the latest commit on `main`.
