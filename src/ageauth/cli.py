from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from .adapters import get_adapter
from .crypto import DecryptionError, EncryptionError, decrypt_bytes, encrypt_bytes
from .manifest import (
    ManifestError,
    add_host_recipient,
    load_manifest,
    manifest_root,
    selected_secret_names,
    write_default_manifest,
)
from .models import PlannedSecret, SecretType
from .nix import secret_age_path, write_host_secrets
from .recipients import (
    RecipientError,
    scan_ssh_host_key,
    ssh_pubkey_file_to_age,
    validate_recipients,
)
from .sources import SourceSpecError, materialize_source, parse_source
from .validation import SecretValidationError, require_valid_secret_payload

app = typer.Typer(
    no_args_is_help=True, help="Ingest CLI auth into age-encrypted NixOS/Colmena secrets."
)
console = Console()

ManifestOpt = Annotated[
    Path,
    typer.Option("--manifest", "-m", help="ageauth YAML manifest path"),
]
HostOpt = Annotated[str, typer.Option("--host", "-h", help="Target host from manifest")]
SourceOpt = Annotated[
    str,
    typer.Option(
        "--source",
        help="Local source home or ssh://host:/absolute/home. Defaults to current HOME.",
    ),
]


def _load(path: Path):
    if not path.exists():
        raise typer.BadParameter(f"manifest not found: {path}; run ageauth init first")
    try:
        return load_manifest(path)
    except ManifestError as exc:
        raise typer.BadParameter(str(exc)) from exc


@app.command()
def init(manifest: ManifestOpt = Path("ageauth.yaml"), force: bool = False) -> None:
    """Create a starter non-secret manifest."""
    if manifest.exists() and not force:
        raise typer.BadParameter(f"manifest already exists: {manifest}; pass --force to overwrite")
    write_default_manifest(manifest)
    console.print(f"[green]wrote[/green] {manifest}")


@app.command()
def scan(
    manifest: ManifestOpt = Path("ageauth.yaml"),
    source: SourceOpt = str(Path.home()),
) -> None:
    """Detect configured auth material in the source home."""
    mf = _load(manifest)
    source_home, tmp = _source_home(source)
    try:
        table = Table(title=f"ageauth scan: {source}")
        table.add_column("secret")
        table.add_column("adapter")
        table.add_column("source")
        table.add_column("size", justify="right")
        table.add_column("target")

        found = 0
        for name, cfg in mf.secrets.items():
            item = get_adapter(cfg.adapter).collect(name, cfg, source_home)
            if not item:
                continue
            found += 1
            table.add_row(
                name, item.adapter, str(item.source), str(item.size), item.target or "(service env)"
            )

        console.print(table)
        console.print(f"found {found} configured auth source(s)")
    finally:
        if tmp:
            tmp.cleanup()


@app.command()
def plan(
    host: HostOpt,
    names: Annotated[list[str] | None, typer.Argument(help="Optional secret names")] = None,
    manifest: ManifestOpt = Path("ageauth.yaml"),
    source: SourceOpt = str(Path.home()),
) -> None:
    """Show proposed secret map for a host, redacted."""
    mf = _load(manifest)
    _require_host(mf, host)
    source_home, tmp = _source_home(source)
    try:
        planned = _plan(mf, manifest, host, names, source_home)
    finally:
        if tmp:
            tmp.cleanup()
    table = Table(title=f"ageauth plan: {host}")
    for column in ["secret", "action", "type", "source", "target", "age path", "mode"]:
        table.add_column(column)
    for p in planned:
        table.add_row(
            p.name,
            p.action,
            p.type.value,
            p.source or "-",
            p.target or "(service env)",
            p.age_path,
            p.mode,
        )
    console.print(table)


@app.command()
def ingest(
    host: HostOpt,
    names: Annotated[
        list[str], typer.Argument(help="Secret names to ingest; omit by using plan profile later")
    ],
    manifest: ManifestOpt = Path("ageauth.yaml"),
    source: SourceOpt = str(Path.home()),
    render_nix: bool = True,
    patch_host_import: bool = False,
) -> None:
    """Encrypt selected configured auth sources and optionally render host Nix declarations."""
    mf = _load(manifest)
    _require_host(mf, host)
    _require_valid_recipients(mf, host, manifest)
    recipients = mf.hosts[host].recipients
    source_home, tmp = _source_home(source)
    try:
        selected_names = _selected_names(mf, host, names)
        for name in selected_names:
            cfg = mf.secrets[name]
            found = get_adapter(cfg.adapter).collect(name, cfg, source_home)
            if not found:
                console.print(f"[yellow]missing[/yellow] {name}: no source found")
                continue
            out = secret_age_path(mf, manifest, host, name)
            try:
                payload = get_adapter(cfg.adapter).payload(found, cfg)
                require_valid_secret_payload(name, cfg, payload)
                encrypt_bytes(payload, out, recipients)
            except (EncryptionError, SecretValidationError, ValueError) as exc:
                raise typer.BadParameter(str(exc)) from exc
            console.print(f"[green]encrypted[/green] {name} -> {out}")
    finally:
        if tmp:
            tmp.cleanup()

    if render_nix:
        nix_path = write_host_secrets(mf, manifest, host, patch_host_import=patch_host_import)
        console.print(f"[green]rendered[/green] {nix_path}")


@app.command(name="env")
def env_file(
    host: HostOpt,
    name: Annotated[str, typer.Option("--name", help="Secret name")],
    src: Annotated[Path, typer.Option("--src", help="Plain env file to encrypt")],
    service: Annotated[str | None, typer.Option("--service", help="Owning service name")] = None,
    manifest: ManifestOpt = Path("ageauth.yaml"),
    render_nix: bool = True,
) -> None:
    """Encrypt a one-off env file using an existing manifest secret entry."""
    mf = _load(manifest)
    _require_host(mf, host)
    if name not in mf.secrets:
        raise typer.BadParameter(f"{name!r} is not in manifest yet; add it before ingesting")
    cfg = mf.secrets[name]
    if cfg.type not in {SecretType.env_file, SecretType.service_env}:
        raise typer.BadParameter(f"{name!r} is {cfg.type.value}, not env/service env")
    if service and cfg.service and service != cfg.service:
        raise typer.BadParameter(
            f"service mismatch: manifest says {cfg.service!r}, got {service!r}"
        )
    if not src.exists() or not src.is_file() or src.stat().st_size == 0:
        raise typer.BadParameter(f"env file is missing/empty: {src}")
    _require_valid_recipients(mf, host, manifest)
    recipients = mf.hosts[host].recipients
    out = secret_age_path(mf, manifest, host, name)
    try:
        payload = src.read_bytes()
        require_valid_secret_payload(name, cfg, payload)
        encrypt_bytes(payload, out, recipients)
    except (EncryptionError, SecretValidationError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    console.print(f"[green]encrypted[/green] {name} -> {out}")
    if render_nix:
        nix_path = write_host_secrets(mf, manifest, host)
        console.print(f"[green]rendered[/green] {nix_path}")


@app.command()
def render(
    host: HostOpt,
    manifest: ManifestOpt = Path("ageauth.yaml"),
    patch_host_import: bool = False,
) -> None:
    """Regenerate host Nix declarations from manifest."""
    mf = _load(manifest)
    _require_host(mf, host)
    path = write_host_secrets(mf, manifest, host, patch_host_import=patch_host_import)
    console.print(f"[green]rendered[/green] {path}")


@app.command()
def recipients(
    host: Annotated[
        str | None, typer.Option("--host", "-h", help="Validate recipients for one host")
    ] = None,
    manifest: ManifestOpt = Path("ageauth.yaml"),
    ssh_pubkey: Annotated[
        Path | None,
        typer.Option("--ssh-pubkey", help="Convert an SSH public key to an age recipient"),
    ] = None,
    scan_host: Annotated[
        str | None,
        typer.Option(
            "--scan-host",
            help="ssh-keyscan a host's ed25519 key and convert it to an age recipient",
        ),
    ] = None,
    add: Annotated[
        str | None,
        typer.Option("--add", help="Append an age recipient to --host in the manifest"),
    ] = None,
) -> None:
    """Validate configured recipients, convert SSH public keys, scan host keys, or update manifest recipients."""
    action_count = sum(1 for item in (ssh_pubkey, scan_host, add) if item)
    if action_count > 1:
        raise typer.BadParameter("use only one of --ssh-pubkey, --scan-host, or --add")
    if ssh_pubkey:
        try:
            console.print(ssh_pubkey_file_to_age(ssh_pubkey))
        except RecipientError as exc:
            raise typer.BadParameter(str(exc)) from exc
        return
    if scan_host:
        try:
            console.print(scan_ssh_host_key(scan_host))
        except RecipientError as exc:
            raise typer.BadParameter(str(exc)) from exc
        return
    if add:
        if not host:
            raise typer.BadParameter("--add requires --host")
        if validate_recipients([add]):
            raise typer.BadParameter(f"invalid age recipient: {add}")
        changed = add_host_recipient(manifest, host, add)
        console.print(
            ("[green]added[/green]" if changed else "[yellow]already present[/yellow]")
            + f" {add} to {host}"
        )
        return

    mf = _load(manifest)
    hosts = [host] if host else sorted(mf.hosts)
    table = Table(title="ageauth recipients")
    table.add_column("host")
    table.add_column("recipient")
    table.add_column("status")
    for host_name in hosts:
        _require_host(mf, host_name)
        host_cfg = mf.hosts[host_name]
        invalid = set(validate_recipients(host_cfg.recipients))
        if not host_cfg.recipients:
            table.add_row(host_name, "-", "missing")
            continue
        for recipient in host_cfg.recipients:
            table.add_row(host_name, recipient, "invalid" if recipient in invalid else "ok")
    console.print(table)


@app.command()
def verify(
    host: HostOpt,
    manifest: ManifestOpt = Path("ageauth.yaml"),
    identity: Annotated[
        list[Path] | None,
        typer.Option("--identity", "-i", help="Age or OpenSSH private identity; repeatable"),
    ] = None,
) -> None:
    """Decrypt and validate every selected secret in addition to checking its age file."""
    mf = _load(manifest)
    _require_host(mf, host)
    root = manifest_root(manifest, mf)
    console.print(f"root: {root}")
    invalid = validate_recipients(mf.hosts[host].recipients)
    fatal = False
    if not mf.hosts[host].recipients:
        console.print(
            f"[yellow]warning[/yellow] {host} has no recipients; ingestion will fail until keys are added"
        )
        fatal = True
    elif invalid:
        console.print("[red]invalid recipients:[/red]")
        for recipient in invalid:
            console.print(f"  {recipient}")
        fatal = True
    else:
        console.print("[green]recipient syntax ok[/green]")
    missing = []
    for name in selected_secret_names(mf, host):
        path = secret_age_path(mf, manifest, host, name)
        if not path.exists():
            missing.append(path)
    if missing:
        console.print("[yellow]missing encrypted files:[/yellow]")
        for path in missing:
            console.print(f"  {path}")
        fatal = True
    else:
        console.print("[green]all expected encrypted files exist[/green]")
    if not missing:
        identities = identity or _default_identity_paths()
        if not identities:
            console.print(
                "[red]content validation unavailable:[/red] no identity supplied; pass --identity"
            )
            fatal = True
        else:
            invalid_secrets: list[tuple[str, str]] = []
            for name in selected_secret_names(mf, host):
                path = secret_age_path(mf, manifest, host, name)
                try:
                    payload = decrypt_bytes(path, identities)
                    require_valid_secret_payload(name, mf.secrets[name], payload)
                except (DecryptionError, SecretValidationError) as exc:
                    detail = str(exc).removeprefix(f"{name}: ")
                    invalid_secrets.append((name, detail))
            if invalid_secrets:
                console.print("[red]invalid encrypted secret contents:[/red]")
                for name, detail in invalid_secrets:
                    console.print(f"  {name}: {detail}")
                fatal = True
            else:
                console.print("[green]all encrypted secret contents are valid[/green]")
    if fatal:
        raise typer.Exit(1)


def _default_identity_paths() -> list[Path]:
    candidates = [
        Path.home() / ".config/age/keys.txt",
        Path("/etc/ssh/ssh_host_ed25519_key"),
    ]
    return _readable_identity_paths(candidates)


def _readable_identity_paths(candidates: list[Path]) -> list[Path]:
    return [
        path
        for path in candidates
        if path.exists() and path.is_file() and os.access(path, os.R_OK)
    ]


def _plan(
    mf, manifest_path: Path, host: str, names: list[str] | None, source_home: Path
) -> list[PlannedSecret]:
    planned: list[PlannedSecret] = []
    for name in _selected_names(mf, host, names):
        cfg = mf.secrets[name]
        found = get_adapter(cfg.adapter).collect(name, cfg, source_home)
        age_path = str(secret_age_path(mf, manifest_path, host, name))
        planned.append(
            PlannedSecret(
                name=name,
                action="ingest" if found else "missing",
                type=cfg.type,
                source=str(found.source) if found else None,
                target=cfg.target,
                age_path=age_path,
                owner=cfg.owner,
                group=cfg.group,
                mode=cfg.mode,
            )
        )
    return planned


def _require_host(mf, host: str) -> None:
    if host not in mf.hosts:
        known = ", ".join(sorted(mf.hosts))
        raise typer.BadParameter(f"unknown host {host!r}; known hosts: {known}")


# Typer passes argument lists as () when omitted in some test paths; normalize to None/list.
def _names_arg(names: list[str] | tuple[str, ...] | None) -> list[str] | None:
    if not names:
        return None
    return list(names)


def _source_home(raw: str):
    try:
        spec = parse_source(raw)
        return materialize_source(spec)
    except SourceSpecError as exc:
        raise typer.BadParameter(str(exc)) from exc


def _selected_names(mf, host: str, names: list[str] | tuple[str, ...] | None) -> list[str]:
    try:
        return selected_secret_names(mf, host, _names_arg(names))
    except ManifestError as exc:
        raise typer.BadParameter(str(exc)) from exc


def _require_valid_recipients(mf, host: str, manifest_path: Path) -> None:
    recipients = mf.hosts[host].recipients
    if not recipients:
        root = manifest_root(manifest_path, mf)
        raise typer.BadParameter(
            f"{host} has no age recipients in {manifest_path}; add host/admin recipients first. "
            f"Try: ageauth recipients --ssh-pubkey {root}/path/to/ssh_host_ed25519_key.pub"
        )
    invalid = validate_recipients(recipients)
    if invalid:
        rendered = ", ".join(invalid)
        raise typer.BadParameter(f"invalid age recipient(s) for {host}: {rendered}")
