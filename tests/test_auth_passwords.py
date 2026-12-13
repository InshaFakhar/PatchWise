import pytest

from patchwise.auth.passwords import (
    PasswordError, hash_password, validate_password, verify_password,
)

GOOD = "correct horse battery"


def test_hash_is_not_the_password_and_has_the_expected_shape():
    stored = hash_password(GOOD)
    assert GOOD not in stored
    parts = stored.split("$")
    assert parts[0] == "scrypt" and len(parts) == 6


def test_correct_password_verifies_and_wrong_one_does_not():
    stored = hash_password(GOOD)
    assert verify_password(GOOD, stored) is True
    assert verify_password(GOOD + "x", stored) is False
    assert verify_password("", stored) is False


def test_same_password_gives_different_hashes_because_of_the_salt():
    assert hash_password(GOOD) != hash_password(GOOD)


def test_too_short_too_long_and_blank_passwords_are_refused():
    for bad in ["short", "a" * 11, "a" * 129, " " * 20, None, 123456789012]:
        with pytest.raises(PasswordError):
            validate_password(bad)
    validate_password("a" * 12)
    validate_password("a" * 128)


def test_verify_never_crashes_on_garbage_stored_values():
    for junk in ["", "plain-text", "scrypt$1$2$3", "md5$1$1$1$aa$bb", "scrypt$x$8$1$zz$zz", None, 5]:
        assert verify_password(GOOD, junk) is False


def test_verify_rejects_non_text_or_oversized_input():
    stored = hash_password(GOOD)
    assert verify_password(None, stored) is False
    assert verify_password("a" * 5000, stored) is False


def test_unicode_passwords_work():
    pw = "pässwörd-ڈیٹا-1234"
    assert verify_password(pw, hash_password(pw)) is True