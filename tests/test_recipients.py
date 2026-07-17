from __future__ import annotations

from ageauth.recipients import validate_age_recipient, validate_recipients


def test_validate_age_recipient_syntax() -> None:
    valid = "age1zsmmghjz6g6leprhe03dj7jqd0fhm4qmvw67k7eucm3709fahduqn2nvrl"
    assert validate_age_recipient(valid)
    assert validate_age_recipient(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILa9PIgXw//rLOtggN9+9u8cMwvCwlSoku/xTx5xS6b1"
    )
    assert not validate_age_recipient("ssh-ed25519 AAAA")
    assert not validate_age_recipient("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI valid-comment")
    assert not validate_age_recipient("lookalike-ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI")
    assert not validate_age_recipient("age1too-short")


def test_validate_recipients_returns_invalid_entries() -> None:
    valid = "age1zsmmghjz6g6leprhe03dj7jqd0fhm4qmvw67k7eucm3709fahduqn2nvrl"
    assert validate_recipients([valid, "bad"]) == ["bad"]
