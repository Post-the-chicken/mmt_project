import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

try:
    from argon2 import PasswordHasher
    _ph = PasswordHasher()
    _HAS_ARGON2 = True
except ImportError:
    _HAS_ARGON2 = False

try:
    import pyotp
    _HAS_PYOTP = True
except ImportError:
    _HAS_PYOTP = False

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _HAS_AESGCM = True
except ImportError:
    _HAS_AESGCM = False

VN_TZ = timezone(timedelta(hours=7))
_RUNTIME_SECRET = secrets.token_hex(32)

def get_policy_secret() -> str:
    return os.environ.get("OGK_POLICY_SECRET") or _RUNTIME_SECRET

def get_aes_key() -> bytes:
    raw = os.environ.get("OGK_AES_KEY")
    if raw:
        return hashlib.sha256(raw.encode("utf-8")).digest()
    return hashlib.sha256(get_policy_secret().encode("utf-8")).digest()

def utcnow() -> datetime:
    return datetime.now(timezone.utc)

def vn_today_str() -> str:
    """Trả về ngày hiện tại theo giờ Việt Nam (UTC+7)."""
    return datetime.now(VN_TZ).strftime("%Y-%m-%d")

def validate_password(password: str) -> None:
    if not password or len(password) < 10:
        raise ValueError("Mật khẩu phải có tối thiểu 10 ký tự.")

def hash_password(password: str) -> str:
    validate_password(password)
    if _HAS_ARGON2:
        return _ph.hash(password)
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"

def verify_password(password: str, stored_hash: str) -> bool:
    if not password or not stored_hash:
        return False
    if stored_hash.startswith("scrypt$"):
        try:
            _, salt_b64, dk_b64 = stored_hash.split("$", 2)
            salt = base64.b64decode(salt_b64)
            expected = base64.b64decode(dk_b64)
            calc = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
            return hmac.compare_digest(calc, expected)
        except Exception:
            return False
    if _HAS_ARGON2:
        try:
            return _ph.verify(stored_hash, password)
        except Exception:
            return False
    return False

def sign_policy(policy_dict: dict, secret: str = None) -> str:
    sec = secret or get_policy_secret()
    canonical = json.dumps(policy_dict, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hmac.new(sec.encode("utf-8"), canonical, hashlib.sha256).hexdigest()

def verify_policy_signature(policy_dict: dict, signature: str, secret: str = None) -> bool:
    if not signature:
        return False
    expected = sign_policy(policy_dict, secret or get_policy_secret())
    return hmac.compare_digest(expected, signature)

def encrypt_aes_gcm(plaintext: str) -> str:
    if not plaintext:
        return ""
    if not _HAS_AESGCM:
        return plaintext
    key = get_aes_key()
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return "aesgcm$" + base64.b64encode(nonce + ct).decode("ascii")

def decrypt_aes_gcm(token_str: str) -> str:
    if not token_str:
        return ""
    if not token_str.startswith("aesgcm$"):
        return token_str
    if not _HAS_AESGCM:
        return token_str
    raw = base64.b64decode(token_str[len("aesgcm$"):])
    nonce, ct = raw[:12], raw[12:]
    return AESGCM(get_aes_key()).decrypt(nonce, ct, None).decode("utf-8")

def generate_enrollment_code(length: int = 8) -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(length))

def create_token(prefix: str = "ogk") -> str:
    return f"{prefix}_{secrets.token_urlsafe(32)}"

def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

_rate_store = defaultdict(list)

def check_ip_rate_limit(ip: str, limit: int = 20, window_seconds: int = 60) -> bool:
    now = time.time()
    hits = [t for t in _rate_store[ip] if now - t < window_seconds]
    if len(hits) >= limit:
        _rate_store[ip] = hits
        return False
    hits.append(now)
    _rate_store[ip] = hits
    return True

def extract_sld(raw: str) -> str:
    if not raw:
        return ""
    s = raw.strip().lower()
    if "://" in s:
        host = urlparse(s).hostname or ""
    else:
        host = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].split(":", 1)[0]
    host = host.strip(".")
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if parts[-2] in ("gov", "edu", "com", "net", "org", "co", "ac") and len(parts[-1]) == 2 and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])

def generate_totp_secret() -> str:
    if _HAS_PYOTP:
        return pyotp.random_base32()
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")

def get_totp_uri(secret: str, username: str, issuer: str = "NguoiBanDongHanh") -> str:
    if _HAS_PYOTP:
        return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)
    return f"otpauth://totp/{issuer}:{username}?secret={secret}&issuer={issuer}"

def verify_totp(secret: str, code: str) -> bool:
    if not secret or not code:
        return False
    if _HAS_PYOTP:
        return pyotp.TOTP(secret).verify(code.strip(), valid_window=1)
    return False

def make_access_token(device_pk: int, ttl: int = 900) -> str:
    body = f"{device_pk}.{int(time.time()) + ttl}"
    return f"acc.{body}." + hmac.new(get_policy_secret().encode(), ("acc." + body).encode(), hashlib.sha256).hexdigest()

def read_access_token(token: str):
    try:
        _, pk, exp, sig = token.split(".")
        good = hmac.new(get_policy_secret().encode(), f"acc.{pk}.{exp}".encode(), hashlib.sha256).hexdigest()
        return int(pk) if hmac.compare_digest(sig, good) and time.time() < int(exp) else None
    except (ValueError, AttributeError):
        return None
