"""Read-only CrowdSec LAPI integration for ARGUS.

ARGUS only reads CrowdSec's active decisions (GET /v1/decisions) with a
bouncer API key. It never creates decisions, calls bouncers, or changes any
firewall/router state. The API key is write-only in the UI and stored in
data/crowdsec.json (mode 600). All functions use the standard library only.
"""
import json
import os
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

DEFAULT_POLL = 60
MIN_POLL = 15
MAX_POLL = 3600
CACHE_VERSION = 1
_LOCK = threading.RLock()


def _config_path(data_dir):
    return os.path.join(data_dir, "crowdsec.json")


def _cache_path(data_dir):
    return os.path.join(data_dir, "crowdsec_cache.json")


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


def load_config(data_dir):
    try:
        with open(_config_path(data_dir), encoding="utf-8") as fh:
            raw = json.load(fh)
        if not isinstance(raw, dict):
            return {}
        return {
            "enabled": bool(raw.get("enabled")),
            "url": str(raw.get("url") or "").strip().rstrip("/"),
            "api_key": str(raw.get("api_key") or ""),
            "poll_interval": max(MIN_POLL, min(MAX_POLL, int(raw.get("poll_interval") or DEFAULT_POLL))),
        }
    except Exception:
        return {"enabled": False, "url": "", "api_key": "", "poll_interval": DEFAULT_POLL}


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
    if "enabled" in patch:
        new["enabled"] = _bool(patch.get("enabled"))
    if "poll_interval" in patch:
        try:
            new["poll_interval"] = max(MIN_POLL, min(MAX_POLL, int(patch.get("poll_interval"))))
        except (TypeError, ValueError):
            return None, "Poll interval must be 15–3600 seconds"
    if new.get("enabled") and not new.get("url"):
        return None, "Add the CrowdSec LAPI URL before enabling integration"
    if new.get("enabled") and not new.get("api_key"):
        return None, "Add the CrowdSec bouncer API key before enabling integration"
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
        },
        "status": {
            "state": status,
            "last_poll": st.get("last_poll"),
            "last_ok": st.get("last_ok"),
            "last_error": st.get("last_error") or "",
            "count": st.get("count", len(cache.get("decisions") or [])),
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
