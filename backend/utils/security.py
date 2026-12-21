"""Password hashing and comparison.

Passwords are stored as PBKDF2-HMAC-SHA256 hashes. The application never
stores or logs the administrator password itself.
"""

import hashlib
import hmac
import os

HASH_ROUNDS = 260000

# Hash of the documented local sample password. Real AWS mode refuses this
# value so a laptop sample password is not reused on a deployed instance.
KNOWN_SAMPLE_HASH = (
    "pbkdf2_sha256$260000$a3f1c9e04b7721d58e6c0ab4d19f3e27$"
    "74fb4ad897677ac0d98ed2c893886c412ecab129424750943ff0ab299e15216d"
)


def hash_password(password, salt=None):
    """Return a stored hash string for a new administrator password."""
    if not isinstance(password, str) or len(password) < 12:
        raise ValueError("Use a password of at least 12 characters.")
    if salt is None:
        salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, HASH_ROUNDS
    )
    return "pbkdf2_sha256$%d$%s$%s" % (HASH_ROUNDS, salt.hex(), digest.hex())


def verify_password(password, stored_hash):
    """Return True when the password matches the stored hash."""
    try:
        algorithm, rounds_text, salt_hex, digest_hex = stored_hash.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        rounds = int(rounds_text)
        if rounds < 100000 or rounds > 1000000:
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt_hex),
            rounds,
        )
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (AttributeError, TypeError, ValueError):
        return False
