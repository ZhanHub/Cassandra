import base64
import hashlib
import hmac
import os
import secrets
import time

SECRET = os.getenv("PHANTOM_SECRET", "change-me-in-production")
SESSION_TTL = 24 * 3600
PBKDF2_ROUNDS = 240_000
COOKIE_NAME = "phantom_session"


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS)
    return f"pbkdf2_sha256${PBKDF2_ROUNDS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, rounds, salt_hex, digest_hex = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        expected = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), int(rounds))
        return hmac.compare_digest(expected.hex(), digest_hex)
    except (ValueError, AttributeError):
        return False


def _sign(payload: str) -> str:
    mac = hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).decode().rstrip("=")


def create_session(user_id: int) -> str:
    payload = f"{user_id}:{int(time.time())}"
    return f"{payload}:{_sign(payload)}"


def read_session(token: str | None) -> int | None:
    if not token:
        return None
    try:
        user_id, issued, signature = token.rsplit(":", 2)
        payload = f"{user_id}:{issued}"
    except ValueError:
        return None
    if not hmac.compare_digest(signature, _sign(payload)):
        return None
    if time.time() - int(issued) > SESSION_TTL:
        return None
    return int(user_id)
