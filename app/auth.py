import base64
import hashlib
import hmac
import os
import secrets
import threading
import time

SESSION_TTL = 24 * 3600
PBKDF2_ROUNDS = 240_000
COOKIE_NAME = "phantom_session"
SECRET_FILE = os.getenv("PHANTOM_SECRET_FILE", "data/.session_secret")
DEFAULT_SECRETS = {
    "",
    "change-me-in-production",
    "please-change-this-secret",
    "change-me-to-a-long-random-string",
}

LOGIN_MAX_FAILURES = 5
LOGIN_LOCK_SECONDS = 300


def _persistent_secret() -> str:
    """Секрет подписи сессий: из окружения, иначе случайный и сохранённый на диск.

    Известный всем дефолтный секрет позволял подделать cookie любого пользователя,
    поэтому дефолты отбрасываются и заменяются криптостойким случайным ключом.
    """
    configured = os.getenv("PHANTOM_SECRET", "").strip()
    if configured not in DEFAULT_SECRETS:
        return configured
    try:
        with open(SECRET_FILE, "r", encoding="utf-8") as fh:
            stored = fh.read().strip()
        if len(stored) >= 32:
            return stored
    except OSError:
        pass
    generated = secrets.token_urlsafe(48)
    try:
        os.makedirs(os.path.dirname(SECRET_FILE) or ".", exist_ok=True)
        fd = os.open(SECRET_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(generated)
    except OSError:
        pass
    return generated


SECRET = _persistent_secret()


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


_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def verify_or_burn(password: str, stored: str | None) -> bool:
    """Проверка пароля за одинаковое время, даже если пользователя нет (без user enumeration)."""
    if stored is None:
        verify_password(password, _DUMMY_HASH)
        return False
    return verify_password(password, stored)


def _sign(payload: str) -> str:
    mac = hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).decode().rstrip("=")


def _password_tag(password_hash: str) -> str:
    """Короткий отпечаток хеша пароля: смена пароля аннулирует все выданные сессии."""
    return hashlib.sha256(password_hash.encode()).hexdigest()[:12]


def create_session(user_id: int, password_hash: str) -> str:
    payload = f"{user_id}:{int(time.time())}:{_password_tag(password_hash)}"
    return f"{payload}:{_sign(payload)}"


def parse_session(token: str | None) -> tuple[int, str] | None:
    """Проверяет подпись и срок cookie. Возвращает (user_id, отпечаток пароля)."""
    if not token:
        return None
    try:
        user_id, issued, tag, signature = token.split(":")
        payload = f"{user_id}:{issued}:{tag}"
        issued_at = int(issued)
        uid = int(user_id)
    except ValueError:
        return None
    if not hmac.compare_digest(signature, _sign(payload)):
        return None
    if not 0 <= time.time() - issued_at <= SESSION_TTL:
        return None
    return uid, tag


def session_matches(tag: str, password_hash: str) -> bool:
    return hmac.compare_digest(tag, _password_tag(password_hash))


class LoginThrottle:
    """Блокировка подбора пароля: после N неудач подряд ключ блокируется на время."""

    def __init__(self, max_failures: int = LOGIN_MAX_FAILURES, lock_seconds: int = LOGIN_LOCK_SECONDS):
        self.max_failures = max_failures
        self.lock_seconds = lock_seconds
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> list[float]:
        window = [t for t in self._failures.get(key, []) if now - t < self.lock_seconds]
        if window:
            self._failures[key] = window
        else:
            self._failures.pop(key, None)
        return window

    def retry_after(self, key: str) -> int:
        now = time.time()
        with self._lock:
            window = self._recent(key, now)
            if len(window) < self.max_failures:
                return 0
            return int(self.lock_seconds - (now - window[0])) + 1

    def fail(self, key: str) -> None:
        with self._lock:
            self._failures.setdefault(key, []).append(time.time())
            if len(self._failures) > 10_000:
                self._failures.clear()

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


login_throttle = LoginThrottle()
