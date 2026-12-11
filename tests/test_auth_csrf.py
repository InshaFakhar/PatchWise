from patchwise.auth import csrf


def test_token_belongs_to_one_session_only():
    a, b = csrf.make_token("session-a"), csrf.make_token("session-b")
    assert a != b and len(a) == 64
    assert csrf.make_token("session-a") == a          # same session, same token
    assert csrf.is_valid("session-a", a) is True
    assert csrf.is_valid("session-a", b) is False


def test_missing_or_wrong_values_are_refused():
    good = csrf.make_token("s")
    for bad in [None, "", "abc", good + "0", good[:-1], 123, b"bytes"]:
        assert csrf.is_valid("s", bad) is False
    assert csrf.is_valid(None, good) is False
    assert csrf.is_valid("", good) is False