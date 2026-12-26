"""CrowdSec LAPI integration for ARGUS.

ARGUS reads CrowdSec's active decisions (GET /v1/decisions) with a bouncer
API key and never calls bouncers or changes any firewall/router state. When
event push is enabled, ARGUS also logs in with a dedicated machine login and
POSTs alerts for repeat inbound attackers to /v1/alerts, so CrowdSec's own
profile turns them into local decisions. Secrets are write-only in the UI and
stored in data/crowdsec.json (mode 600). Standard library only.
"""
import ipaddress
import json
import os
import re
import sqlite3
import struct
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

DEFAULT_POLL = 60
MIN_POLL = 15
MAX_POLL = 3600
CACHE_VERSION = 1
DEFAULT_PUSH_THRESHOLD = 30
DEFAULT_PUSH_WINDOW = 60
DEFAULT_PUSH_COOLDOWN = 600
PUSH_INTERVAL = 30
PUSH_SCENARIO = "crowdsecurity/argus-inbound-repeat"
_LOCK = threading.RLock()
_TOKEN_LOCK = threading.Lock()
_TOKENS = {}  # (lapi_url, machine_id) -> JWT


def _config_path(data_dir):
    return os.path.join(data_dir, "crowdsec.json")


def _cache_path(data_dir):
    return os.path.join(data_dir, "crowdsec_cache.json")


def _push_state_path(data_dir):
    return os.path.join(data_dir, "crowdsec_push.json")


def normalize_version(value):
    """Normalize a CrowdSec version string: drop a leading v, build hash and suffix."""
    return str(value or "").strip().lstrip("vV").split("-")[0].split("+")[0]


def parse_metrics_version(text):
    """Extract the CrowdSec engine version from its Prometheus cs_info metric."""
    m = re.search(r'cs_info\{[^}]*version="([^"]+)"', str(text or ""))
    if not m:
        return ""
    return normalize_version(m.group(1))


def _clamp_int(value, default, low, high):
    """Clamp a settings integer, falling back to the default on bad input."""
    try:
        return max(low, min(high, int(value)))
    except (TypeError, ValueError):
        return default


def _atomic_write(path, obj, mode=0o600):
    """Write JSON atomically with restrictive permissions (API key/config)."""
    folder = os.path.dirname(path) or "."
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".crowdsec-", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, separators=(",", ":"))
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def _bool(value):
    """Normalize JSON/API booleans without treating the string 'false' as true."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def _valid_url(url):
    try:
        parsed = urllib.parse.urlparse(str(url or "").strip())
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except Exception:
        return False


def _default_config():
    """Full config shape with defaults, used when the file is missing or bad."""
    return {
        "enabled": False, "url": "", "api_key": "", "poll_interval": DEFAULT_POLL, "metrics_url": "",
        "push_enabled": False, "machine_id": "", "machine_password": "",
        "push_threshold": DEFAULT_PUSH_THRESHOLD, "push_window_s": DEFAULT_PUSH_WINDOW,
        "push_cooldown_s": DEFAULT_PUSH_COOLDOWN,
    }


def load_config(data_dir):
    try:
        with open(_config_path(data_dir), encoding="utf-8") as fh:
            raw = json.load(fh)
        if not isinstance(raw, dict):
            return _default_config()
        return {
            "enabled": bool(raw.get("enabled")),
            "url": str(raw.get("url") or "").strip().rstrip("/"),
            "api_key": str(raw.get("api_key") or ""),
            "poll_interval": max(MIN_POLL, min(MAX_POLL, int(raw.get("poll_interval") or DEFAULT_POLL))),
            "metrics_url": str(raw.get("metrics_url") or "").strip().rstrip("/"),
            "push_enabled": bool(raw.get("push_enabled")),
            "machine_id": str(raw.get("machine_id") or "").strip()[:200],
            "machine_password": str(raw.get("machine_password") or ""),
            "push_threshold": _clamp_int(raw.get("push_threshold"), DEFAULT_PUSH_THRESHOLD, 1, 1000),
            "push_window_s": _clamp_int(raw.get("push_window_s"), DEFAULT_PUSH_WINDOW, 10, 3600),
            "push_cooldown_s": _clamp_int(raw.get("push_cooldown_s"), DEFAULT_PUSH_COOLDOWN, 60, 86400),
        }
    except Exception:
        return _default_config()


def load_cache(data_dir):
    try:
        with open(_cache_path(data_dir), encoding="utf-8") as fh:
            raw = json.load(fh)
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


def save_config(data_dir, patch):
    """Validate and persist CrowdSec settings; blank API key keeps the saved key."""
    if not isinstance(patch, dict):
        return None, "invalid CrowdSec settings"
    cur = load_config(data_dir)
    new = dict(cur)
    if "url" in patch:
        url = str(patch.get("url") or "").strip().rstrip("/")
        if url and not _valid_url(url):
            return None, "CrowdSec URL must be a plain http(s) URL like http://192.168.1.20:8080"
        new["url"] = url
    if patch.get("api_key") not in (None, ""):
        new["api_key"] = str(patch.get("api_key"))[:500]
    if "metrics_url" in patch:
        murl = str(patch.get("metrics_url") or "").strip().rstrip("/")
        if murl and not _valid_url(murl):
            return None, "Metrics URL must be a plain http(s) URL like http://192.168.1.20:6060/metrics"
        new["metrics_url"] = murl
    if "enabled" in patch:
        new["enabled"] = _bool(patch.get("enabled"))
    if "poll_interval" in patch:
        try:
            new["poll_interval"] = max(MIN_POLL, min(MAX_POLL, int(patch.get("poll_interval"))))
        except (TypeError, ValueError):
            return None, "Poll interval must be 15–3600 seconds"
    if "push_enabled" in patch:
        new["push_enabled"] = _bool(patch.get("push_enabled"))
    if "machine_id" in patch:
        new["machine_id"] = str(patch.get("machine_id") or "").strip()[:200]
    if patch.get("machine_password") not in (None, ""):
        new["machine_password"] = str(patch.get("machine_password"))[:500]
    for key, default, low, high, label in (
        ("push_threshold", DEFAULT_PUSH_THRESHOLD, 1, 1000, "Push threshold must be 1–1000 blocks"),
        ("push_window_s", DEFAULT_PUSH_WINDOW, 10, 3600, "Push window must be 10–3600 seconds"),
        ("push_cooldown_s", DEFAULT_PUSH_COOLDOWN, 60, 86400, "Push cooldown must be 60–86400 seconds"),
    ):
        if key in patch:
            try:
                new[key] = max(low, min(high, int(patch.get(key))))
            except (TypeError, ValueError):
                return None, label
    if new.get("enabled") and not new.get("url"):
        return None, "Add the CrowdSec LAPI URL before enabling integration"
    if new.get("enabled") and not new.get("api_key"):
        return None, "Add the CrowdSec bouncer API key before enabling integration"
    if new.get("push_enabled"):
        if not new.get("url"):
            return None, "Add the CrowdSec LAPI URL before enabling event push"
        if not new.get("machine_id"):
            return None, "Add the CrowdSec machine id before enabling event push"
        if not new.get("machine_password"):
            return None, "Add the CrowdSec machine password before enabling event push"
    _atomic_write(_config_path(data_dir), new, 0o600)
    return new, None


def public_state(data_dir):
    """Sanitized config/status for /api/config and Setup; never exposes api_key."""
    cfg = load_config(data_dir)
    cache = load_cache(data_dir)
    st = cache.get("status") if isinstance(cache.get("status"), dict) else {}
    if not cfg.get("url"):
        status = "not_configured"
    elif not cfg.get("enabled"):
        status = "disabled"
    elif st.get("last_error"):
        status = "error"
    elif st.get("last_ok"):
        status = "live"
    else:
        status = "connecting"
    return {
        "config": {
            "enabled": bool(cfg.get("enabled")),
            "url": cfg.get("url") or "",
            "has_api_key": bool(cfg.get("api_key")),
            "poll_interval": cfg.get("poll_interval") or DEFAULT_POLL,
            "metrics_url": cfg.get("metrics_url") or "",
            "push_enabled": bool(cfg.get("push_enabled")),
            "machine_id": cfg.get("machine_id") or "",
            "has_machine_password": bool(cfg.get("machine_password")),
            "push_threshold": cfg.get("push_threshold") or DEFAULT_PUSH_THRESHOLD,
            "push_window_s": cfg.get("push_window_s") or DEFAULT_PUSH_WINDOW,
            "push_cooldown_s": cfg.get("push_cooldown_s") or DEFAULT_PUSH_COOLDOWN,
        },
        "status": {
            "state": status,
            "last_poll": st.get("last_poll"),
            "last_ok": st.get("last_ok"),
            "last_error": st.get("last_error") or "",
            "count": st.get("count", len(cache.get("decisions") or [])),
            "push_last_ok": st.get("push_last_ok"),
            "push_last_error": st.get("push_last_error") or "",
            "push_sent": int(st.get("push_sent") or 0),
        },
        "summary": cache.get("summary") or {},
    }


def _norm_decision(row, now):
    """Normalize a LAPI decision row into a stable UI-friendly shape."""
    if not isinstance(row, dict):
        return None
    value = str(row.get("value") or "").strip()
    if not value:
        return None
    until = row.get("until")
    until_ts = None
    if isinstance(until, (int, float)):
        until_ts = int(until)
    elif isinstance(until, str) and until:
        try:
            # LAPI uses RFC3339 timestamps; normalize Z for fromisoformat.
            until_ts = int(datetime.fromisoformat(until.replace("Z", "+00:00")).timestamp())
        except Exception:
            until_ts = None
    return {
        "id": row.get("id"),
        "uuid": row.get("uuid") or "",
        "origin": str(row.get("origin") or ""),
        "type": str(row.get("type") or "ban"),
        "scope": str(row.get("scope") or "Ip"),
        "value": value,
        "duration": str(row.get("duration") or ""),
        "until": until,
        "until_ts": until_ts,
        "scenario": str(row.get("scenario") or ""),
        "simulated": _bool(row.get("simulated")),
        "active": until_ts is None or until_ts > now,
    }


def _summarize(decisions):
    by_scope = {}
    by_type = {}
    by_scenario = {}
    simulated = 0
    for row in decisions:
        scope = row.get("scope") or "Ip"
        typ = row.get("type") or "ban"
        scenario = row.get("scenario") or "unknown"
        by_scope[scope] = by_scope.get(scope, 0) + 1
        by_type[typ] = by_type.get(typ, 0) + 1
        by_scenario[scenario] = by_scenario.get(scenario, 0) + 1
        if row.get("simulated"):
            simulated += 1
    return {
        "total": len(decisions),
        "ips": by_scope.get("Ip", 0),
        "ranges": by_scope.get("Range", 0),
        "simulated": simulated,
        "by_type": [{"name": k, "count": v} for k, v in sorted(by_type.items(), key=lambda kv: -kv[1])],
        "by_scope": [{"name": k, "count": v} for k, v in sorted(by_scope.items(), key=lambda kv: -kv[1])],
        "top_scenarios": [{"name": k, "count": v} for k, v in sorted(by_scenario.items(), key=lambda kv: -kv[1])[:8]],
    }


def _request(cfg, path, timeout=15):
    url = str(cfg.get("url") or "").rstrip("/") + path
    req = urllib.request.Request(url, method="GET", headers={
        "X-Api-Key": str(cfg.get("api_key") or ""),
        "Accept": "application/json",
        "User-Agent": "argus-crowdsec-readonly/1.0",
    })
    with urllib.request.urlopen(req, timeout=timeout) as response:
        raw = response.read()
        try:
            return json.loads(raw.decode("utf-8", "replace")) if raw else []
        except Exception as exc:
            raise ValueError("CrowdSec returned invalid JSON") from exc


def _map_error(exc):
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code in (401, 403):
            return "CrowdSec rejected the API key (HTTP %s)" % exc.code
        if exc.code == 429:
            return "CrowdSec LAPI is rate-limiting requests (HTTP 429)"
        return "CrowdSec rejected the request (HTTP %s)" % exc.code
    if isinstance(exc, urllib.error.URLError):
        return "Cannot reach CrowdSec LAPI: %s" % str(exc.reason)[:160]
    return str(exc)[:200]


def test_connection(data_dir, draft=None):
    """Probe the LAPI decisions endpoint with saved settings plus optional draft fields."""
    saved = load_config(data_dir)
    cfg = dict(saved)
    if isinstance(draft, dict):
        for key in ("url", "api_key"):
            if draft.get(key) not in (None, ""):
                cfg[key] = str(draft.get(key)).strip().rstrip("/") if key == "url" else str(draft.get(key))
    if not cfg.get("url"):
        return {"ok": False, "error": "Add the CrowdSec LAPI URL first"}
    if not cfg.get("api_key"):
        return {"ok": False, "error": "Add the CrowdSec bouncer API key first"}
    if not _valid_url(cfg.get("url")):
        return {"ok": False, "error": "CrowdSec URL must be a plain http(s) URL"}
    try:
        rows = _request(cfg, "/v1/decisions?limit=1")
        decisions = rows if isinstance(rows, list) else []
        return {"ok": True, "message": "Connected to CrowdSec LAPI", "decisions": len(decisions)}
    except Exception as exc:
        return {"ok": False, "error": _map_error(exc)}


def poll_once(data_dir, force=False):
    """Fetch active decisions from CrowdSec LAPI and cache them for the UI."""
    cfg = load_config(data_dir)
    now = int(time.time())
    with _LOCK:
        cache = load_cache(data_dir)
        status = dict(cache.get("status") or {})
        status["last_attempt"] = now
        if not cfg.get("url") or not cfg.get("api_key"):
            status.update({"last_error": "CrowdSec is not configured", "count": 0})
            cache.update({"version": CACHE_VERSION, "status": status, "decisions": [],
                          "updated_at": now, "summary": _summarize([])})
            _atomic_write(_cache_path(data_dir), cache, 0o600)
            return {"ok": False, "error": "CrowdSec is not configured"}
        try:
            # Ask for a bounded snapshot; LAPI returns active decisions only.
            rows = _request(cfg, "/v1/decisions?limit=1000")
            rows = rows if isinstance(rows, list) else []
            decisions = [d for d in (_norm_decision(row, now) for row in rows) if d and d.get("active")]
            decisions.sort(key=lambda r: (r.get("until_ts") or 10**12, r.get("value") or ""))
            summary = _summarize(decisions)
            status.update({"last_poll": now, "last_ok": now, "last_error": "", "count": len(decisions)})
            cache.update({"version": CACHE_VERSION, "status": status, "decisions": decisions,
                          "updated_at": now, "summary": summary})
            _atomic_write(_cache_path(data_dir), cache, 0o600)
            return {"ok": True, "decisions": len(decisions), "summary": summary}
        except Exception as exc:
            msg = _map_error(exc)
            status.update({"last_poll": now, "last_error": msg})
            cache.update({"version": CACHE_VERSION, "status": status,
                          "decisions": cache.get("decisions") or [],
                          "summary": cache.get("summary") or {}, "updated_at": cache.get("updated_at") or now})
            _atomic_write(_cache_path(data_dir), cache, 0o600)
            return {"ok": False, "error": msg}


def payload(data_dir, search="", scope="", limit=200):
    """Build the CrowdSec panel payload; filters are applied locally to the cache."""
    state = public_state(data_dir)
    cache = load_cache(data_dir)
    decisions = list(cache.get("decisions") or [])
    term = str(search or "").strip().lower()
    scope_filter = str(scope or "").strip().lower()
    if scope_filter and scope_filter != "all":
        decisions = [d for d in decisions if str(d.get("scope") or "").lower() == scope_filter]
    if term:
        decisions = [d for d in decisions if term in " ".join(str(d.get(k) or "") for k in
            ("value", "scenario", "origin", "type", "scope")).lower()]
    try:
        limit = max(1, min(1000, int(limit or 200)))
    except (TypeError, ValueError):
        limit = 200
    return {
        "generated_at": int(time.time()),
        "enabled": state["config"]["enabled"],
        "config": state["config"],
        "status": state["status"],
        "summary": cache.get("summary") or _summarize([]),
        "decisions": decisions[:limit],
        "total": len(decisions),
        "search": str(search or ""),
        "scope": str(scope or ""),
    }


def investigate(data_dir, ips=None, text=None, limit=30):
    """Return cached CrowdSec decisions matching IPs or free text."""
    cache = load_cache(data_dir)
    decisions = list(cache.get("decisions") or [])
    out = []
    if ips:
        wanted = {str(ip).strip() for ip in ips if ip}
        out = [d for d in decisions if str(d.get("value") or "").strip() in wanted]
    else:
        term = str(text or "").strip().lower()
        if term:
            out = [d for d in decisions if term in " ".join(str(d.get(k) or "") for k in
                ("value", "scenario", "origin", "type", "scope")).lower()]
    try:
        limit = max(1, min(200, int(limit or 30)))
    except (TypeError, ValueError):
        limit = 30
    return out[:limit]


def _iso_utc(ts):
    """RFC3339 UTC timestamp for CrowdSec alert start/stop fields."""
    return datetime.fromtimestamp(int(ts), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _int_to_ip(value):
    """ARGUS stores IPv4 sources as big-endian uint32 integers."""
    try:
        return ".".join(str(b) for b in struct.pack("!I", int(value) & 0xFFFFFFFF))
    except Exception:
        return ""


def _machine_login(cfg):
    """Exchange the machine login for a JWT that can POST alerts to LAPI."""
    url = str(cfg.get("url") or "").rstrip("/") + "/v1/watchers/login"
    body = json.dumps({
        "machine_id": str(cfg.get("machine_id") or ""),
        "password": str(cfg.get("machine_password") or ""),
        "scenarios": [PUSH_SCENARIO],
    }).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json", "Accept": "application/json",
        "User-Agent": "argus-crowdsec-push/1.0",
    })
    with urllib.request.urlopen(req, timeout=15) as response:
        data = json.loads(response.read().decode("utf-8", "replace") or "{}")
    token = str(data.get("token") or "")
    if not token:
        raise ValueError("CrowdSec login returned no token")
    return token


def _auth_post(cfg, path, payload, timeout=15):
    """POST JSON to LAPI with the cached machine JWT; re-login once on 401."""
    key = (str(cfg.get("url") or ""), str(cfg.get("machine_id") or ""))
    with _TOKEN_LOCK:
        token = _TOKENS.get(key)
    if not token:
        token = _machine_login(cfg)
        with _TOKEN_LOCK:
            _TOKENS[key] = token
    for attempt in (1, 2):
        req = urllib.request.Request(
            str(cfg.get("url") or "").rstrip("/") + path,
            data=json.dumps(payload).encode("utf-8"), method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json",
                     "Authorization": "Bearer " + token,
                     "User-Agent": "argus-crowdsec-push/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as response:
                raw = response.read().decode("utf-8", "replace")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            if exc.code == 401 and attempt == 1:
                with _TOKEN_LOCK:
                    _TOKENS.pop(key, None)
                token = _machine_login(cfg)
                with _TOKEN_LOCK:
                    _TOKENS[key] = token
                continue
            raise


def _repeat_sources(data_dir, now, window_s, threshold):
    """Inbound sources with at least `threshold` Skynet blocks in the window.

    Opens a short read-only connection so the collector thread's SQLite
    handle is never shared across threads.
    """
    db_path = os.path.join(data_dir, "skynet.db")
    if not os.path.exists(db_path):
        return []
    uri = "file:" + urllib.parse.quote(db_path) + "?mode=ro"
    try:
        con = sqlite3.connect(uri, uri=True, timeout=10)
    except Exception:
        return []
    try:
        rows = con.execute(
            "SELECT src, COUNT(*), MIN(ts), MAX(ts) FROM events "
            "WHERE kind = 1 AND ts >= ? AND ts <= ? GROUP BY src HAVING COUNT(*) >= ?",
            (int(now) - int(window_s), int(now), int(threshold))).fetchall()
    except Exception:
        return []
    finally:
        con.close()
    out = []
    for src, count, first_ts, last_ts in rows:
        ip = _int_to_ip(src)
        try:
            # Skip LAN, loopback, CGNAT and documentation ranges; only real
            # internet sources should ever be pushed to CrowdSec.
            if not ip or not ipaddress.ip_address(ip).is_global:
                continue
        except ValueError:
            continue
        out.append({"ip": ip, "count": int(count), "first": int(first_ts), "last": int(last_ts)})
    return out


def _load_cooldowns(data_dir):
    """Per-IP cooldown map, persisted so a container restart keeps dedupe."""
    try:
        with open(_push_state_path(data_dir), encoding="utf-8") as fh:
            raw = json.load(fh)
        cool = raw.get("cooldowns") if isinstance(raw, dict) else {}
        raw2 = {}
        for ip, ts in (cool or {}).items():
            try:
                raw2[str(ip)] = int(ts)
            except (TypeError, ValueError):
                continue
        return raw2
    except Exception:
        return {}


def _save_cooldowns(data_dir, cooldowns, now, cooldown_s):
    """Persist only cooldowns still relevant to the next cycles."""
    cutoff = int(now) - max(int(cooldown_s) * 2, 3600)
    trimmed = {ip: ts for ip, ts in cooldowns.items() if ts >= cutoff}
    _atomic_write(_push_state_path(data_dir), {"cooldowns": trimmed}, 0o600)


def _build_alert(cfg, source, now):
    """One CrowdSec alert object for a repeat inbound source (matches the
    payload accepted by LAPI: scenario_hash/scenario_version are required)."""
    ip = source["ip"]
    window = int(cfg.get("push_window_s") or DEFAULT_PUSH_WINDOW)
    threshold = int(cfg.get("push_threshold") or DEFAULT_PUSH_THRESHOLD)
    start_ts = source.get("first") or (now - window)
    stop_ts = source.get("last") or now
    return {
        "scenario": PUSH_SCENARIO,
        "scenario_hash": "",
        "scenario_version": "",
        "message": "ARGUS: %d inbound Skynet blocks from %s in %ds" % (source["count"], ip, window),
        "events_count": int(source["count"]),
        "capacity": threshold,
        "leakspeed": "1m" if window == 60 else "%ds" % window,
        "start_at": _iso_utc(start_ts),
        "stop_at": _iso_utc(stop_ts),
        "simulated": False,
        "remediation": True,
        "source": {"scope": "Ip", "value": ip, "ip": ip},
        "events": [{"timestamp": _iso_utc(stop_ts),
                    "meta": [{"key": "source_ip", "value": ip},
                             {"key": "service", "value": "argus"}]}],
    }


def _update_push_status(data_dir, now, ok, sent, error):
    """Merge push outcome into the cached status without losing decisions."""
    with _LOCK:
        cache = load_cache(data_dir)
        status = dict(cache.get("status") or {})
        status["push_last_try"] = now
        if ok:
            status["push_last_ok"] = now
            status["push_last_error"] = ""
        else:
            status["push_last_error"] = (error or "push failed")[:300]
        status["push_sent"] = int(status.get("push_sent") or 0) + int(sent or 0)
        cache.update({"version": CACHE_VERSION, "status": status})
        _atomic_write(_cache_path(data_dir), cache, 0o600)


def push_once(data_dir, now=None, sources=None):
    """Push alerts for repeat inbound sources; no-op when push is off."""
    cfg = load_config(data_dir)
    now = int(now if now is not None else time.time())
    if not (cfg.get("push_enabled") and cfg.get("url") and cfg.get("machine_id") and cfg.get("machine_password")):
        return {"ok": False, "skipped": True, "sent": 0, "sources": [], "error": ""}
    if sources is None:
        sources = _repeat_sources(data_dir, now, cfg.get("push_window_s") or DEFAULT_PUSH_WINDOW,
                                  cfg.get("push_threshold") or DEFAULT_PUSH_THRESHOLD)
    cooldowns = _load_cooldowns(data_dir)
    cooldown_s = int(cfg.get("push_cooldown_s") or DEFAULT_PUSH_COOLDOWN)
    sent = 0
    sent_sources = []
    errors = []
    for source in sources:
        ip = source.get("ip")
        if not ip:
            continue
        if now - int(cooldowns.get(ip, 0)) < cooldown_s:
            continue
        try:
            _auth_post(cfg, "/v1/alerts", [_build_alert(cfg, source, now)])
            cooldowns[ip] = now
            sent += 1
            sent_sources.append({"ip": ip, "events": int(source.get("count") or 0)})
        except Exception as exc:
            errors.append("%s: %s" % (ip, _map_error(exc)))
    if sent:
        _save_cooldowns(data_dir, cooldowns, now, cooldown_s)
    error = "; ".join(errors)[:300]
    if sent or error:
        _update_push_status(data_dir, now, not errors, sent, error)
    return {"ok": not errors, "skipped": False, "sent": sent, "sources": sent_sources, "error": error}


def push_loop(data_dir):
    """Periodic repeat-inbound detection; only pushes when enabled."""
    while True:
        try:
            cfg = load_config(data_dir)
            if (cfg.get("push_enabled") and cfg.get("url") and cfg.get("machine_id")
                    and cfg.get("machine_password")):
                push_once(data_dir)
        except Exception:
            pass
        time.sleep(PUSH_INTERVAL)


def poll_loop(data_dir):
    """Background polling loop; sleeps for the configured interval."""
    while True:
        try:
            cfg = load_config(data_dir)
            if cfg.get("enabled") and cfg.get("url") and cfg.get("api_key"):
                poll_once(data_dir)
            time.sleep(max(MIN_POLL, int(cfg.get("poll_interval") or DEFAULT_POLL)))
        except Exception:
            time.sleep(DEFAULT_POLL)
