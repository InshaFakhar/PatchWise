"""CSRF protection.

The attack: you are logged in to PatchWise. You open a bad web page. That page secretly
sends a POST to PatchWise (for example "Defer this finding"). Your browser attaches your
login cookie by itself, so without protection the server would obey.

The defence: every form also carries a secret token that only the real PatchWise page
knows. The token is calculated from the session cookie, which the bad page cannot read,
so it cannot calculate the token either. A POST without the right token is refused.
"""

import hashlib
import hmac

FIELD_NAME = "csrf_token"
HEADER_NAME = "x-csrf-token"
_KEY = b"patchwise-csrf-v1"       # a label, not a secret; the secrecy comes from the session token


def make_token(session_token):
    return hmac.new(_KEY, session_token.encode("utf-8"), hashlib.sha256).hexdigest()


def is_valid(session_token, submitted):
    """True only if `submitted` is the token belonging to this session."""
    if not session_token or not isinstance(submitted, str):
        return False
    return hmac.compare_digest(make_token(session_token), submitted)