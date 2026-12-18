"""Optional admin login for ARGUS.

Credentials and session signing live in DATA/auth.json (mode 600). Login is off
by default; enabling it requires an admin username and a strong password.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
import time

AUTH_FILENAME = "auth.json"
SESSION_COOKIE = "argus_session"
SESSION_TTL = 7 * 86400
MIN_STRENGTH = "good"
STRENGTH_ORDER = {"very_weak": 0, "weak": 1, "good": 2, "strong": 3}
STRENGTH_LABELS = {"very_weak": "Very weak", "weak": "Weak", "good": "Good", "strong": "Strong"}
_USER_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
_WEAK_RE = re.compile(
    r"(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef|qwerty|asdf|zxcv|"
    r"password|letmein|welcome|admin|login|argus|iloveyou)", re.I)
_REPEAT_RE = re.compile(r"(.)\1{2,}")
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P, _SCRYPT_LEN = 2 ** 14, 8, 1, 32

# auth.json changes only when an admin enables, disables or changes the password.
# Cache the parsed file by (mtime_ns, size) so each protected request does not
# re-open and re-parse JSON several times (the file is mode 600 and small).
_CACHE = {"path": None, "sig": None, "cfg": None}
_CACHE_LOCK = threading.Lock()


def path(data_dir):
    """Return the auth state file for a data directory."""
    return os.path.join(data_dir, AUTH_FILENAME)


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(text):
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def _empty():
    """Return the safe default auth state (login off, no credentials)."""
    return {"enabled": False, "username": "", "salt": "", "password_hash": "",
            "session_secret": "", "updated_at": 0}


def load(data_dir):
    """Load auth.json, using an mtime/size cache; always returns a fresh dict copy."""
    target = path(data_dir)
    try:
        st = os.stat(target)
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        sig = None
    with _CACHE_LOCK:
        if _CACHE["path"] == target and _CACHE["sig"] == sig and _CACHE["cfg"] is not None:
            return dict(_CACHE["cfg"])
    cfg = _empty()
    if sig is not None:
        try:
            with open(target, encoding="utf-8") as fh:
                raw = json.load(fh)
            if isinstance(raw, dict):
                cfg.update(raw)
        except Exception:
            pass
    with _CACHE_LOCK:
        _CACHE.update({"path": target, "sig": sig, "cfg": dict(cfg)})
    return cfg


def _save(data_dir, cfg):
    """Atomically write auth.json with mode 600 and invalidate the cache."""
    os.makedirs(data_dir, exist_ok=True)
    target = path(data_dir)
    fd, tmp = tempfile.mkstemp(prefix=".auth-", dir=data_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(cfg, indent=1) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, target)
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    with _CACHE_LOCK:
        _CACHE.update({"path": None, "sig": None, "cfg": None})


def is_enabled(data_dir, demo=False):
    """True only when login is fully configured and not running as the demo."""
    if demo:
        return False
    cfg = load(data_dir)
    return bool(cfg.get("enabled") and cfg.get("username") and cfg.get("password_hash")
                and cfg.get("salt") and cfg.get("session_secret"))


def public(data_dir, demo=False):
    """Return the non-secret auth state suitable for an API response."""
    cfg = load(data_dir)
    on = is_enabled(data_dir, demo=demo)
    return {"enabled": on, "username": cfg.get("username", "") if on else "",
            "min_strength": MIN_STRENGTH, "strength_labels": STRENGTH_LABELS}


def password_strength(password):
    """Classify a password as very_weak, weak, good or strong.

    The thresholds are mirrored in index.html so the meter matches the backend.
    Minimum accepted is Good: 12+ chars with at least three character classes
    and no obvious repeated/sequential/common password pattern.
    """
    pw = password or ""
    if not pw:
        return "very_weak"
    classes = sum(1 for rx in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]") if re.search(rx, pw))
    weak = bool(_REPEAT_RE.search(pw)) or bool(_WEAK_RE.search(pw))
    if len(pw) < 8 or classes < 2:
        return "very_weak"
    if len(pw) < 12 or classes < 3 or weak:
        return "weak"
    if (len(pw) >= 16 and classes >= 4) or (len(pw) >= 20 and classes >= 3):
        return "strong"
    return "good"


def validate_username(username):
    """Validate and trim an admin username; returns (username, error)."""
    username = str(username or "").strip()
    if not _USER_RE.match(username):
        return None, "Username must be 3-32 characters: letters, numbers, dot, dash or underscore"
    return username, None


def validate_password(password, confirm):
    """Check confirmation, length and minimum strength; returns (password, error)."""
    password = str(password or "")
    if password != str(confirm or ""):
        return None, "Passwords do not match"
    if len(password) > 512:
        return None, "Password is too long"
    strength = password_strength(password)
    if STRENGTH_ORDER[strength] < STRENGTH_ORDER[MIN_STRENGTH]:
        return None, "Password strength must be Good or Strong"
    return password, None


def _hash_password(password, salt_b64):
    """Derive the stored scrypt hash for a password and base64 salt."""
    salt = _unb64(salt_b64)
    raw = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N,
                         r=_SCRYPT_R, p=_SCRYPT_P, dklen=_SCRYPT_LEN)
    return _b64(raw)


def _check_password(password, salt_b64, expected_b64):
    """Constant-time verification of a submitted password against the stored hash."""
    try:
        candidate = _hash_password(str(password or ""), salt_b64)
    except Exception:
        return False
    return hmac.compare_digest(candidate, expected_b64 or "")


def enable(data_dir, username, password, confirm):
    """Create the admin credentials and turn login on; returns (cfg, error)."""
    username, err = validate_username(username)
    if err:
        return None, err
    password, err = validate_password(password, confirm)
    if err:
        return None, err
    cfg = load(data_dir)
    if is_enabled(data_dir):
        return None, "Login is already enabled"
    salt = _b64(secrets.token_bytes(16))
    cfg.update({"enabled": True, "username": username, "salt": salt,
                "password_hash": _hash_password(password, salt),
                "session_secret": _b64(secrets.token_bytes(32)),
                "updated_at": int(time.time())})
    _save(data_dir, cfg)
    return cfg, None


def authenticate(data_dir, username, password):
    """Verify a login attempt without revealing whether the username or password was wrong."""
    cfg = load(data_dir)
    if not is_enabled(data_dir):
        return False
    user_ok = hmac.compare_digest(str(username or ""), str(cfg.get("username") or ""))
    pass_ok = _check_password(password, cfg.get("salt") or "", cfg.get("password_hash") or "")
    return bool(user_ok and pass_ok)


def change_password(data_dir, current_password, new_password, confirm, demo=False):
    """Rotate the password and session secret after verifying the current password."""
    if not is_enabled(data_dir, demo=demo):
        return None, "Login is not enabled"
    cfg = load(data_dir)
    if not _check_password(current_password, cfg.get("salt") or "", cfg.get("password_hash") or ""):
        return None, "Current password is incorrect"
    new_password, err = validate_password(new_password, confirm)
    if err:
        return None, err
    salt = _b64(secrets.token_bytes(16))
    cfg.update({"salt": salt, "password_hash": _hash_password(new_password, salt),
                "session_secret": _b64(secrets.token_bytes(32)),
                "updated_at": int(time.time())})
    _save(data_dir, cfg)
    return cfg, None


def disable(data_dir, current_password, demo=False):
    """Clear credentials and turn login off after verifying the current password."""
    if not is_enabled(data_dir, demo=demo):
        return True, None
    cfg = load(data_dir)
    if not _check_password(current_password, cfg.get("salt") or "", cfg.get("password_hash") or ""):
        return False, "Current password is incorrect"
    cfg = _empty()
    cfg["updated_at"] = int(time.time())
    _save(data_dir, cfg)
    return True, None


def make_session(data_dir, username=None, now=None):
    """Create a signed, expiring session cookie payload."""
    cfg = load(data_dir)
    if not is_enabled(data_dir):
        return ""
    user = str(username or cfg.get("username") or "")
    exp = int((now if now is not None else time.time()) + SESSION_TTL)
    payload = _b64(json.dumps({"u": user, "e": exp}, separators=(",", ":")).encode("utf-8"))
    sig = _b64(hmac.new(_unb64(cfg["session_secret"]), payload.encode("ascii"), hashlib.sha256).digest())
    return payload + "." + sig


def verify_session(data_dir, value, now=None):
    """Verify a session cookie signature, username and expiry."""
    if not is_enabled(data_dir):
        return False
    try:
        payload, sig = str(value or "").split(".", 1)
        cfg = load(data_dir)
        expected = _b64(hmac.new(_unb64(cfg["session_secret"]), payload.encode("ascii"), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected):
            return False
        info = json.loads(_unb64(payload).decode("utf-8"))
        if not isinstance(info, dict):
            return False
        if not hmac.compare_digest(str(info.get("u") or ""), str(cfg.get("username") or "")):
            return False
        if int(info.get("e") or 0) <= int(now if now is not None else time.time()):
            return False
        return True
    except Exception:
        return False
