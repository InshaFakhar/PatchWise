"""Password hashing with scrypt (Python standard library, no extra install).

Why hash?  If the database file leaks, nobody should be able to read passwords.
A hash is a one-way scramble: easy to compute from the password, practically
impossible to turn back into the password.

Why salt?  A random salt is mixed into every hash, so two users with the same
password get different hashes, and ready-made "rainbow tables" are useless.

Why scrypt?  It is deliberately slow and memory-hungry, which makes guessing
millions of passwords per second very expensive for an attacker.

Stored format (one text field):   scrypt$N$r$p$salt_hex$hash_hex
The cost settings are stored inside the text, so we can raise them later and
old passwords will still verify.
"""

import hashlib
import hmac
import secrets

SCHEME = "scrypt"
N = 2 ** 15          # CPU/memory cost
R = 8                # block size
P = 1                # parallelism
SALT_BYTES = 16
KEY_BYTES = 32
MAXMEM = 128 * 1024 * 1024   # scrypt at N=2**15, r=8 needs about 32 MB

MIN_LENGTH = 12
MAX_LENGTH = 128     # an upper limit stops someone sending a huge password to burn CPU


class PasswordError(ValueError):
    """The password does not meet the rules."""


def validate_password(password):
    """Raise PasswordError if the password breaks the rules. Returns None if fine."""
    if not isinstance(password, str):
        raise PasswordError("Password must be text.")
    if len(password) < MIN_LENGTH:
        raise PasswordError(f"Password must be at least {MIN_LENGTH} characters.")
    if len(password) > MAX_LENGTH:
        raise PasswordError(f"Password must be at most {MAX_LENGTH} characters.")
    if not password.strip():
        raise PasswordError("Password cannot be only spaces.")


def _derive(password, salt, n, r, p):
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p,
                          maxmem=MAXMEM, dklen=KEY_BYTES)


def hash_password(password):
    """Return the text to store in the database for this password."""
    validate_password(password)
    salt = secrets.token_bytes(SALT_BYTES)
    digest = _derive(password, salt, N, R, P)
    return f"{SCHEME}${N}${R}${P}${salt.hex()}${digest.hex()}"


def verify_password(password, stored):
    """True only if `password` matches the stored hash. Never raises on bad input."""
    try:
        scheme, n, r, p, salt_hex, hash_hex = stored.split("$")
        if scheme != SCHEME or not isinstance(password, str) or len(password) > MAX_LENGTH:
            return False
        expected = bytes.fromhex(hash_hex)
        actual = _derive(password, bytes.fromhex(salt_hex), int(n), int(r), int(p))
    except (AttributeError, ValueError, TypeError):
        return False
    # compare_digest takes the same time however many characters match,
    # so an attacker cannot learn the hash by timing the comparison.
    return hmac.compare_digest(actual, expected)