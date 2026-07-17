from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any

import yaml

from .models import SecretConfig, SecretType


ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
PLACEHOLDER_RE = re.compile(
    r"^(?:"
    r"<[^>]+>|"
    r"(?:change|replace)[-_ ]?(?:me|this|with.*)|"
    r"(?:your|insert|enter)[-_ ].*|"
    r"(?:placeholder|dummy|example|sample|redacted|todo|tbd|unset|not[-_ ]?set|"
    r"not[-_ ]?needed|none|null|xxx+|secret|password|token|api[-_ ]?key)"
    r")$",
    re.IGNORECASE,
)


class SecretValidationError(ValueError):
    pass


def validate_secret_payload(name: str, cfg: SecretConfig, payload: bytes) -> list[str]:
    errors: list[str] = []
    if not payload or not payload.strip():
        return ["payload is empty"]
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        return ["payload is not UTF-8 text"]

    if cfg.adapter == "gh":
        errors.extend(_validate_gh_yaml(text))
    elif cfg.adapter == "docker":
        errors.extend(_validate_docker_json(text))
    elif cfg.type in {SecretType.env_file, SecretType.service_env} or cfg.adapter in {
        "env_file",
        "env_key",
        "hermes_env",
    }:
        errors.extend(_validate_env_file(text, cfg.required_keys))
    else:
        errors.extend(_placeholder_errors([text.strip()]))

    return [f"{name}: {error}" for error in errors]


def require_valid_secret_payload(name: str, cfg: SecretConfig, payload: bytes) -> None:
    errors = validate_secret_payload(name, cfg, payload)
    if errors:
        raise SecretValidationError("; ".join(errors))


def _validate_gh_yaml(text: str) -> list[str]:
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError:
        return ["GitHub auth is not valid YAML"]
    if not isinstance(document, dict) or not document:
        return ["GitHub auth must contain at least one host mapping"]

    tokens: list[str] = []
    errors: list[str] = []
    for host, entry in document.items():
        if not isinstance(host, str) or not host.strip():
            errors.append("GitHub auth contains an empty host name")
            continue
        if not isinstance(entry, dict):
            errors.append(f"GitHub host {host!r} must map to an object")
            continue
        token = entry.get("oauth_token")
        if not isinstance(token, str) or not token.strip():
            errors.append(f"GitHub host {host!r} has no oauth_token")
        else:
            tokens.append(token)
    errors.extend(_placeholder_errors(tokens))
    return errors


def _validate_docker_json(text: str) -> list[str]:
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        return ["Docker auth is not valid JSON"]
    if not isinstance(document, dict):
        return ["Docker auth must be a JSON object"]
    auths = document.get("auths")
    if not isinstance(auths, dict) or not auths:
        return ["Docker auth must contain a non-empty auths object"]

    credentials: list[str] = []
    errors: list[str] = []
    for registry, entry in auths.items():
        if not isinstance(registry, str) or not registry.strip():
            errors.append("Docker auth contains an empty registry name")
            continue
        if not isinstance(entry, dict):
            errors.append(f"Docker registry {registry!r} must map to an object")
            continue
        auth = entry.get("auth")
        identity_token = entry.get("identitytoken")
        present = [
            value for value in (auth, identity_token) if isinstance(value, str) and value.strip()
        ]
        if not present:
            helpers = document.get("credHelpers")
            registry_helper = helpers.get(registry) if isinstance(helpers, dict) else None
            global_helper = document.get("credsStore")
            if not any(
                isinstance(helper, str) and helper.strip()
                for helper in (registry_helper, global_helper)
            ):
                errors.append(f"Docker registry {registry!r} has no credential or helper")
        if isinstance(auth, str) and auth.strip():
            try:
                decoded = base64.b64decode(auth, validate=True).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError):
                errors.append(f"Docker registry {registry!r} has invalid base64 auth")
            else:
                if ":" not in decoded:
                    errors.append(f"Docker registry {registry!r} auth has no username separator")
                else:
                    _, password = decoded.split(":", 1)
                    credentials.append(password)
        if isinstance(identity_token, str) and identity_token.strip():
            credentials.append(identity_token)
    errors.extend(_placeholder_errors(credentials))
    return errors


def _validate_env_file(text: str, required_keys: list[str]) -> list[str]:
    assignments: dict[str, str] = {}
    errors: list[str] = []
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line.removeprefix("export ").lstrip()
        if "=" not in line:
            errors.append(f"environment line {line_number} is not an assignment")
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not ENV_KEY_RE.fullmatch(key):
            errors.append(f"environment line {line_number} has an invalid key")
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        assignments[key] = value

    if not assignments:
        errors.append("environment file contains no assignments")

    for key in required_keys:
        value = assignments.get(key)
        if value is None:
            errors.append(f"required environment key {key!r} is missing")
        elif not value.strip():
            errors.append(f"required environment key {key!r} is empty")
        elif _is_placeholder(value):
            errors.append(f"required environment key {key!r} contains a placeholder")

    required = set(required_keys)
    for key, value in assignments.items():
        if _is_placeholder_env_key(key):
            errors.append(f"environment key {key!r} is a placeholder field")
        elif (key in required or _is_sensitive_env_key(key)) and _is_placeholder(value):
            errors.append(f"environment key {key!r} contains a placeholder")
    return list(dict.fromkeys(errors))


def _placeholder_errors(values: list[Any]) -> list[str]:
    return ["credential contains a placeholder" for value in values if _is_placeholder(value)]


def _is_placeholder(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    rendered = value.strip()
    if not rendered:
        return True
    lowered = rendered.lower()
    if (
        "${" in rendered
        or "placeholder" in lowered
        or "replace_with" in lowered
        or "replace-with" in lowered
    ):
        return True
    return bool(PLACEHOLDER_RE.fullmatch(rendered))


def _is_sensitive_env_key(key: str) -> bool:
    upper = key.upper()
    return any(
        marker in upper
        for marker in ("API_KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL", "AUTH")
    )


def _is_placeholder_env_key(key: str) -> bool:
    upper = key.upper()
    return "PLACEHOLDER" in upper or upper.startswith(("DUMMY_", "EXAMPLE_"))
