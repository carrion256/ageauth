from __future__ import annotations

import pytest

from ageauth.sources import SourceSpec, SourceSpecError, parse_source


def test_parse_local_source_home() -> None:
    spec = parse_source("/home/operator")

    assert spec == SourceSpec(kind="local", home="/home/operator")


def test_parse_ssh_source_with_home() -> None:
    spec = parse_source("ssh://source-host:/home/operator")

    assert spec.kind == "ssh"
    assert spec.host == "source-host"
    assert spec.home == "/home/operator"


def test_parse_ssh_source_requires_absolute_home() -> None:
    with pytest.raises(SourceSpecError, match="absolute"):
        parse_source("ssh://source-host:home/operator")
