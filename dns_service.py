"""DNS filtering support for ARGUS.

AdGuard Home and Pi-hole v6 are implemented through their read-only HTTP APIs.
Both normalize into the same dns_queries table so the DNS tab, Investigate and
Setup flow stay provider-agnostic.  Diversion remains a coming-soon placeholder.

All credentials live in data/dns.json (mode 600); the public API returns only a
``has_password`` boolean.  ARGUS never writes to the DNS provider.
"""
import base64
import hashlib
import json
import os
import re
import sqlite3
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

DAY = 86400

PROVIDERS = [
    {
        "id": "adguard",
        "label": "AdGuard Home",
        "project_url": "https://github.com/AdguardTeam/AdGuardHome",
        "available": True,
        "description": "Network-wide DNS filtering with query log, filter lists and stats.",
    },
    {
        "id": "pihole",
        "label": "Pi-hole",
        "project_url": "https://pi-hole.net/",
        "available": True,
        "description": "Pi-hole v6 DNS sinkhole; read-only API (query log, stats, blocklists).",
    },
    {
        "id": "diversion",
        "label": "Diversion",
        "project_url": "https://diversion.ch/",
        "available": False,
        "status": "coming_soon",
        "description": "Router-side dnsmasq ad blocker; SSH/log adapter planned.",
    },
]

DEFAULTS = {
    "enabled": False,
    "provider": "adguard",
    "url": "",
    "username": "",
    "password": "",
    "poll_interval": 60,
    "raw_retention_days": 90,
    "store_allowed": False,
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS dns_queries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source TEXT NOT NULL,
  ts INTEGER NOT NULL,
  client_ip TEXT,
  client_name TEXT,
  domain TEXT NOT NULL,
  qtype TEXT,
  verdict TEXT NOT NULL,
  reason TEXT,
  filter_name TEXT,
  rule_text TEXT,
  answer TEXT,
  upstream TEXT,
  elapsed_ms REAL,
  event_key TEXT UNIQUE
);
CREATE INDEX IF NOT EXISTS dnsq_ts ON dns_queries(ts);
CREATE INDEX IF NOT EXISTS dnsq_domain_ts ON dns_queries(domain, ts);
CREATE INDEX IF NOT EXISTS dnsq_client_ts ON dns_queries(client_ip, ts);
CREATE INDEX IF NOT EXISTS dnsq_verdict_ts ON dns_queries(verdict, ts);
CREATE TABLE IF NOT EXISTS dns_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
"""

_POLL_LOCK = threading.Lock()
_PIHOLE_LOCK = threading.Lock()
_PIHOLE_SESSIONS = {}


def _config_path(data_dir):
    return os.path.join(data_dir, "dns.json")


def _db_path(data_dir):
    return os.path.join(data_dir, "dns.db")


def _atomic_write(path, payload, mode=0o600):
    """Write a small config file atomically with a unique temporary name."""
    folder = os.path.dirname(path) or "."
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".dns-", dir=folder)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def _bool(v):
    return str(v).strip().lower() in ("1", "true", "on", "yes")


def _valid_url(url):
    if not url:
        return True
    return bool(re.match(r"^https?://[A-Za-z0-9][A-Za-z0-9.\-]*(:\d{1,5})?(/[A-Za-z0-9._\-/]*)?$", url))


def load_config(data_dir):
    """Load dns.json over defaults; never mutates the stored file."""
    cfg = dict(DEFAULTS)
    try:
        with open(_config_path(data_dir), encoding="utf-8") as fh:
            saved = json.load(fh)
        if isinstance(saved, dict):
            for k in DEFAULTS:
                if k in saved:
                    cfg[k] = saved[k]
    except Exception:
        pass
    cfg["enabled"] = bool(cfg.get("enabled"))
    cfg["poll_interval"] = max(15, min(3600, int(cfg.get("poll_interval") or 60)))
    cfg["raw_retention_days"] = max(1, min(3650, int(cfg.get("raw_retention_days") or 90)))
    cfg["store_allowed"] = bool(cfg.get("store_allowed"))
    return cfg


def save_config(data_dir, patch):
    """Validate and persist DNS settings; blank password keeps the stored one."""
    cur = load_config(data_dir)
    new = dict(cur)
    if not isinstance(patch, dict):
        return None, "invalid DNS settings"
    if "provider" in patch:
        provider = str(patch.get("provider") or "adguard").strip().lower()
        if provider not in ("adguard", "pihole", "diversion"):
            return None, "unsupported DNS provider"
        if provider == "diversion":
            return None, "Diversion support is coming soon"
        new["provider"] = provider
    if "url" in patch:
        url = str(patch.get("url") or "").strip().rstrip("/")
        if not _valid_url(url):
            return None, "DNS URL must be a plain http(s) URL like http://192.168.1.30:3001"
        new["url"] = url
    if "username" in patch:
        new["username"] = str(patch.get("username") or "").strip()[:120]
    if "password" in patch and patch.get("password") not in (None, ""):
        new["password"] = str(patch.get("password"))[:500]
    provider_changed = str(new.get("provider") or "adguard").lower() != str(cur.get("provider") or "adguard").lower()
    if provider_changed and patch.get("password") in (None, ""):
        # Never carry the previous provider's password into a different product.
        new["password"] = ""
    if "enabled" in patch:
        new["enabled"] = _bool(patch.get("enabled"))
    if "store_allowed" in patch:
        new["store_allowed"] = _bool(patch.get("store_allowed"))
    if "poll_interval" in patch:
        try:
            new["poll_interval"] = max(15, min(3600, int(patch.get("poll_interval"))))
        except Exception:
            return None, "Poll interval must be 15–3600 seconds"
    if "raw_retention_days" in patch:
        try:
            new["raw_retention_days"] = max(1, min(3650, int(patch.get("raw_retention_days"))))
        except Exception:
            return None, "Retention must be 1–3650 days"
    if new.get("enabled") and not new.get("url"):
        return None, "Add the %s URL before enabling DNS filtering" % ("Pi-hole" if new.get("provider") == "pihole" else "AdGuard Home")
    if new.get("enabled") and new.get("provider") == "pihole" and not new.get("password"):
        return None, "Add the Pi-hole password before enabling DNS filtering"
    connection_changed = (
        new.get("url") != cur.get("url") or new.get("username") != cur.get("username")
        or new.get("provider") != cur.get("provider")
        or ("password" in patch and patch.get("password") not in (None, "") and new.get("password") != cur.get("password"))
    )
    _atomic_write(_config_path(data_dir), (json.dumps(new, indent=2, sort_keys=True) + "\n").encode())
    if connection_changed and new.get("provider") in ("adguard", "pihole"):
        # Old status/stats belong to the previous connection; force a fresh poll/status.
        _meta_set(data_dir, "status", "{}")
        _meta_set(data_dir, "stats", "{}")
        _meta_set(data_dir, "stats_at", "0")
    return new, None


def _meta_get(data_dir, key, default=None):
    try:
        con = sqlite3.connect(_db_path(data_dir), timeout=20)
        try:
            row = con.execute("SELECT value FROM dns_meta WHERE key=?", (key,)).fetchone()
            return row[0] if row else default
        finally:
            con.close()
    except Exception:
        return default


def _meta_set(data_dir, key, value):
    try:
        con = sqlite3.connect(_db_path(data_dir), timeout=20)
        try:
            con.execute("CREATE TABLE IF NOT EXISTS dns_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID")
            con.execute("INSERT OR REPLACE INTO dns_meta(key,value) VALUES(?,?)", (key, value))
            con.commit()
        finally:
            con.close()
    except Exception:
        pass


def _ensure_db(data_dir):
    os.makedirs(data_dir, exist_ok=True)
    con = sqlite3.connect(_db_path(data_dir), timeout=30)
    try:
        con.execute("PRAGMA journal_mode=WAL")
        con.executescript(SCHEMA)
        con.commit()
    finally:
        con.close()


def _status(data_dir):
    raw = _meta_get(data_dir, "status")
    try:
        d = json.loads(raw) if raw else {}
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _set_status(data_dir, patch):
    cur = _status(data_dir)
    cur.update(patch)
    _meta_set(data_dir, "status", json.dumps(cur))


def public_state(data_dir):
    """Public DNS config/status for /api/config and Setup; never exposes password."""
    cfg = load_config(data_dir)
    st = _status(data_dir)
    if not cfg.get("url"):
        ag_status = "not_configured"
    elif not cfg.get("enabled"):
        ag_status = "disabled"
    elif st.get("last_error"):
        ag_status = "error"
    elif st.get("last_ok"):
        ag_status = "live"
    else:
        ag_status = "connecting"
    active = str(cfg.get("provider") or "adguard").lower()
    providers = []
    for p in PROVIDERS:
        item = dict(p)
        if p["id"] == active:
            item["status"] = ag_status
        elif not p.get("available"):
            item["status"] = "coming_soon"
        else:
            item["status"] = "available"
        providers.append(item)
    return {
        "config": {
            "enabled": bool(cfg.get("enabled")),
            "provider": cfg.get("provider") or "adguard",
            "url": cfg.get("url") or "",
            "username": cfg.get("username") or "",
            "has_password": bool(cfg.get("password")),
            "poll_interval": cfg.get("poll_interval"),
            "raw_retention_days": cfg.get("raw_retention_days"),
            "store_allowed": bool(cfg.get("store_allowed")),
        },
        "providers": providers,
        "status": st,
    }


# ---------------------------------------------------------------- AdGuard Home provider

def _agh_request(cfg, path, timeout=12):
    base = str(cfg.get("url") or "").rstrip("/")
    if not base:
        raise ValueError("AdGuard URL is not configured")
    auth = base64.b64encode(((cfg.get("username") or "") + ":" + (cfg.get("password") or "")).encode()).decode()
    req = urllib.request.Request(base + path, headers={
        "Authorization": "Basic " + auth,
        "Accept": "application/json",
        "User-Agent": "ARGUS/1.0 (self-hosted ASUS router dashboard)",
    })
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read(16 * 1024 * 1024)
    return json.loads(raw.decode("utf-8", "replace"))


def _parse_ts(value):
    """Parse AdGuard RFC3339 timestamps (which can include nanoseconds)."""
    if isinstance(value, (int, float)):
        return int(value)
    s = str(value or "").strip()
    if not s:
        return int(time.time())
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    try:
        return int(datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp())
    except Exception:
        try:
            return int(datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp())
        except Exception:
            return int(time.time())


def _classify(event):
    reason = str(event.get("reason") or "")
    rules = event.get("rules") or []
    if reason.startswith("Rewrite"):
        return "rewrite"
    if reason.startswith(("Filtered", "Blocked")):
        return "blocked"
    if reason.startswith("NotFiltered"):
        return "allowed"
    if rules:
        return "blocked"
    return "allowed"


def _answer_text(answers):
    parts = []
    for a in answers or []:
        if isinstance(a, dict):
            v = str(a.get("value") or "")
            if v:
                parts.append(v)
        elif a:
            parts.append(str(a))
    return ", ".join(parts)[:500]


def _normalize_query(source, entry):
    q = entry.get("question") if isinstance(entry.get("question"), dict) else {}
    domain = str(q.get("name") or "").strip().lower()
    if not domain:
        return None
    client = str(entry.get("client") or "").strip()
    cname = ""
    ci = entry.get("client_info")
    if isinstance(ci, dict):
        cname = str(ci.get("name") or ci.get("who") or "").strip()
    rules = entry.get("rules")
    if not isinstance(rules, list):
        rules = []
    rule_text = "; ".join(str((r or {}).get("text") or "") for r in rules if isinstance(r, dict))[:500]
    verdict = _classify(entry)
    ts = _parse_ts(entry.get("time"))
    answer = _answer_text(entry.get("answer"))
    upstream = str(entry.get("upstream") or "")
    try:
        elapsed = float(entry.get("elapsedMs") or 0)
    except Exception:
        elapsed = 0.0
    key_src = "|".join([str(source), str(entry.get("time") or ""), client, domain, str(q.get("type") or ""),
                        str(entry.get("status") or ""), str(entry.get("reason") or ""), upstream, answer])
    return {
        "source": source, "ts": ts, "client_ip": client, "client_name": cname, "domain": domain,
        "qtype": str(q.get("type") or ""), "verdict": verdict,
        "reason": str(entry.get("reason") or "")[:120],
        "filter_name": "", "rule_text": rule_text, "answer": answer, "upstream": upstream[:300],
        "elapsed_ms": elapsed, "event_key": hashlib.sha1(key_src.encode("utf-8", "replace")).hexdigest(),
        "_filter_id": (rules[0] or {}).get("filter_list_id") if rules and isinstance(rules[0], dict) else None,
    }


def _adguard_filters(cfg):
    """Return {filter_list_id: filter name} from /control/filtering/status."""
    try:
        data = _agh_request(cfg, "/control/filtering/status")
        return {int(f.get("id")): str(f.get("name") or "Filter") for f in (data.get("filters") or [])
                if isinstance(f, dict) and f.get("id") is not None}
    except Exception:
        return {}


def _adguard_poll(cfg):
    """Fetch AdGuard status, stats and the latest query-log page."""
    source = "adguard"
    status = _agh_request(cfg, "/control/status")
    stats = _agh_request(cfg, "/control/stats")
    log = _agh_request(cfg, "/control/querylog?limit=1000")
    filters = _adguard_filters(cfg)
    events = []
    for entry in (log.get("data") or []):
        if not isinstance(entry, dict):
            continue
        ev = _normalize_query(source, entry)
        if not ev:
            continue
        fid = ev.pop("_filter_id", None)
        try:
            ev["filter_name"] = filters.get(int(fid), "") if fid is not None else ""
        except Exception:
            ev["filter_name"] = ""
        events.append(ev)
    return {"events": events, "stats": stats, "status": status, "filters": filters}


# ---------------------------------------------------------------- Pi-hole v6 provider
#
# Pi-hole v6 exposes a JSON API under /api. Authentication is a short-lived
# session SID from POST /api/auth, sent as X-FTL-SID on every read-only call.
# ARGUS only reads stats, lists and the query log; it never changes Pi-hole
# settings, blocklists or blocking state.

PIHOLE_BLOCKED_STATUSES = {
    "GRAVITY", "GRAVITY_CNAME", "REGEX", "REGEX_CNAME", "DENYLIST",
    "DENYLIST_CNAME", "EXTERNAL_BLOCKED_IP", "EXTERNAL_BLOCKED_NULL",
    "EXTERNAL_BLOCKED_NXRA",
}


def _pihole_base(cfg):
    base = str(cfg.get("url") or "").rstrip("/")
    if not base:
        raise ValueError("Pi-hole URL is not configured")
    if base.endswith("/admin"):
        base = base[:-6]
    if base.endswith("/api"):
        base = base[:-4]
    return base


def _pihole_request(cfg, path, sid=None, body=None, timeout=12):
    """Call one Pi-hole v6 API path; optionally authenticate first."""
    headers = {
        "Accept": "application/json",
        "User-Agent": "ARGUS/1.0 (self-hosted ASUS router dashboard)",
    }
    if sid:
        headers["X-FTL-SID"] = sid
    data = None
    method = "GET"
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
        method = "POST"
    req = urllib.request.Request(_pihole_base(cfg) + path, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read(16 * 1024 * 1024)
    return json.loads(raw.decode("utf-8", "replace"))


def _pihole_session_key(cfg):
    password = str(cfg.get("password") or "")
    return (_pihole_base(cfg), hashlib.sha256(password.encode("utf-8")).hexdigest())


def _pihole_clear_session(cfg):
    key = _pihole_session_key(cfg)
    with _PIHOLE_LOCK:
        _PIHOLE_SESSIONS.pop(key, None)


def _pihole_login(cfg, force=False):
    """Create/reuse a read-only Pi-hole session and return its SID."""
    if not cfg.get("password"):
        raise ValueError("Pi-hole password is not configured")
    key = _pihole_session_key(cfg)
    now = time.time()
    if not force:
        with _PIHOLE_LOCK:
            cached = _PIHOLE_SESSIONS.get(key)
            if cached and cached[1] > now + 30:
                return cached[0]
    try:
        data = _pihole_request(cfg, "/api/auth", body={"password": cfg.get("password") or ""})
    except urllib.error.HTTPError as e:
        if e.code == 429:
            raise ValueError("Pi-hole is rate-limiting login attempts — wait a minute and retry")
        raise
    session = data.get("session") if isinstance(data, dict) else None
    sid = str((session or {}).get("sid") or "").strip() if isinstance(session, dict) else ""
    if not sid or not (session or {}).get("valid", False):
        raise ValueError("Pi-hole login failed — check the password")
    try:
        validity = int((session or {}).get("validity") or 1800)
    except Exception:
        validity = 1800
    ttl = max(60, min(validity - 60, 1500))
    with _PIHOLE_LOCK:
        _PIHOLE_SESSIONS[key] = (sid, now + ttl)
    return sid


def _pihole_get(cfg, path):
    """Authenticated read with one automatic re-login if the session expired."""
    sid = _pihole_login(cfg)
    try:
        return _pihole_request(cfg, path, sid=sid)
    except urllib.error.HTTPError as e:
        if e.code == 401:
            _pihole_clear_session(cfg)
            sid = _pihole_login(cfg, force=True)
            return _pihole_request(cfg, path, sid=sid)
        raise


def _pihole_counts(items, key, value_key):
    out = []
    for it in (items or [])[:12]:
        if isinstance(it, dict):
            k = str(it.get(key) or "").strip()
            if k:
                out.append({k: int(it.get(value_key) or 0)})
    return out


def _normalize_pihole_query(entry, filters=None):
    """Convert one Pi-hole /api/queries row into the shared dns_queries shape."""
    if not isinstance(entry, dict):
        return None
    domain = str(entry.get("domain") or "").strip().lower()
    if not domain:
        return None
    client = entry.get("client") if isinstance(entry.get("client"), dict) else {}
    client_ip = str(client.get("ip") or "").strip()
    client_name = str(client.get("name") or "").strip()
    status = str(entry.get("status") or "").strip().upper()
    verdict = "blocked" if status in PIHOLE_BLOCKED_STATUSES else "allowed"
    reply = entry.get("reply") if isinstance(entry.get("reply"), dict) else {}
    try:
        elapsed = float(reply.get("time") or 0) * 1000.0
    except Exception:
        elapsed = 0.0
    filter_name = ""
    lid = entry.get("list_id")
    if status.startswith("GRAVITY"):
        filter_name = "Gravity"
    elif status in ("DENYLIST", "DENYLIST_CNAME"):
        filter_name = "Exact denylist"
    elif status in ("REGEX", "REGEX_CNAME"):
        filter_name = "Regex denylist"
    elif lid is not None:
        try:
            filter_name = str((filters or {}).get(int(lid)) or "")
        except Exception:
            filter_name = ""
    try:
        ts = int(float(entry.get("time") or 0))
    except Exception:
        ts = int(time.time())
    raw_id = str(entry.get("id") if entry.get("id") is not None else "")
    key_src = "|".join(["pihole", raw_id, str(entry.get("time") or ""), client_ip, domain,
                        str(entry.get("type") or ""), status])
    return {
        "source": "pihole", "ts": ts, "client_ip": client_ip, "client_name": client_name,
        "domain": domain, "qtype": str(entry.get("type") or ""), "verdict": verdict,
        "reason": status[:120], "filter_name": filter_name, "rule_text": "",
        "answer": str(reply.get("type") or "")[:60],
        "upstream": str(entry.get("upstream") or "")[:300], "elapsed_ms": elapsed,
        "event_key": hashlib.sha1(key_src.encode("utf-8", "replace")).hexdigest(),
    }


def _pihole_poll(cfg):
    """Fetch Pi-hole status, stats, blocklists and the latest query-log page."""
    version = _pihole_get(cfg, "/api/info/version")
    summary = _pihole_get(cfg, "/api/stats/summary")
    top_blocked = _pihole_get(cfg, "/api/stats/top_domains?blocked=true&count=12")
    top_queried = _pihole_get(cfg, "/api/stats/top_domains?blocked=false&count=12")
    top_clients = _pihole_get(cfg, "/api/stats/top_clients?blocked=false&count=12")
    try:
        blocking = _pihole_get(cfg, "/api/dns/blocking")
    except Exception:
        blocking = {"blocking": "enabled"}
    filters = {}
    try:
        for kind in ("block", "allow"):
            ld = _pihole_get(cfg, "/api/lists?type=" + kind)
            for lst in (ld.get("lists") or []):
                if isinstance(lst, dict) and lst.get("id") is not None:
                    filters[int(lst["id"])] = str(lst.get("comment") or lst.get("address") or "Filter list")
    except Exception:
        pass
    log = _pihole_get(cfg, "/api/queries?length=1000")
    events = []
    for entry in (log.get("queries") or []):
        ev = _normalize_pihole_query(entry, filters)
        if ev:
            events.append(ev)
    q = summary.get("queries") if isinstance(summary.get("queries"), dict) else {}
    ver = version.get("version") if isinstance(version.get("version"), dict) else {}
    core = ((ver.get("core") or {}).get("local") or {}).get("version") or ""
    web = ((ver.get("web") or {}).get("local") or {}).get("version") or ""
    ftl = ((ver.get("ftl") or {}).get("local") or {}).get("version") or ""
    clients = top_clients.get("clients") if isinstance(top_clients.get("clients"), list) else []
    client_counts = []
    for c in clients[:12]:
        if not isinstance(c, dict):
            continue
        ip = str(c.get("ip") or "").strip()
        if ip:
            client_counts.append({ip: int(c.get("count") or 0)})
    stats = {
        "provider": "pihole",
        "num_dns_queries": int(q.get("total") or 0),
        "num_blocked_filtering": int(q.get("blocked") or 0),
        "percent_blocked": float(q.get("percent_blocked") or 0),
        "unique_domains": int(q.get("unique_domains") or 0),
        "top_blocked_domains": _pihole_counts(top_blocked.get("domains"), "domain", "count"),
        "top_queried_domains": _pihole_counts(top_queried.get("domains"), "domain", "count"),
        "top_clients": client_counts,
    }
    status = {
        "version": str(core),
        "ftl_version": str(ftl),
        "web_version": str(web),
        "running": True,
        "protection_enabled": str((blocking or {}).get("blocking") or "").lower() == "enabled",
    }
    return {"events": events, "stats": stats, "status": status, "filters": filters}


def _pihole_test(cfg):
    version = _pihole_get(cfg, "/api/info/version")
    summary = _pihole_get(cfg, "/api/stats/summary")
    try:
        blocking = _pihole_get(cfg, "/api/dns/blocking")
    except Exception:
        blocking = {"blocking": "enabled"}
    ver = version.get("version") if isinstance(version.get("version"), dict) else {}
    core = ((ver.get("core") or {}).get("local") or {}).get("version") or ""
    ftl = ((ver.get("ftl") or {}).get("local") or {}).get("version") or ""
    q = summary.get("queries") if isinstance(summary.get("queries"), dict) else {}
    return {"ok": True, "message": "Connected to Pi-hole",
            "version": str(core), "ftl_version": str(ftl), "running": True,
            "protection_enabled": str((blocking or {}).get("blocking") or "").lower() == "enabled",
            "queries": int(q.get("total") or 0), "blocked": int(q.get("blocked") or 0)}


def test_connection(data_dir, draft=None):
    """Test the selected DNS provider using saved settings plus optional draft fields."""
    saved_cfg = load_config(data_dir)
    cfg = dict(saved_cfg)
    if isinstance(draft, dict):
        for k in ("provider", "url", "username", "password"):
            if k in draft and draft.get(k) not in (None, ""):
                cfg[k] = draft[k]
        if str(cfg.get("provider") or "adguard").lower() != str(saved_cfg.get("provider") or "adguard").lower() and draft.get("password") in (None, ""):
            cfg["password"] = ""
    provider = str(cfg.get("provider") or "adguard").lower()
    if provider == "diversion":
        return {"ok": False, "error": "Diversion support is coming soon"}
    if not cfg.get("url"):
        return {"ok": False, "error": "Add the %s URL first" % ("Pi-hole" if provider == "pihole" else "AdGuard Home")}
    try:
        if provider == "pihole":
            return _pihole_test(cfg)
        status = _agh_request(cfg, "/control/status")
        stats = _agh_request(cfg, "/control/stats")
        return {"ok": True, "message": "Connected to AdGuard Home",
                "version": status.get("version"), "running": bool(status.get("running")),
                "protection_enabled": bool(status.get("protection_enabled")),
                "queries": stats.get("num_dns_queries"), "blocked": stats.get("num_blocked_filtering")}
    except urllib.error.HTTPError as e:
        if provider == "pihole":
            msg = "Pi-hole rejected the request (HTTP %s)" % e.code
            if e.code in (401, 403):
                msg = "Pi-hole login failed — check the password"
            return {"ok": False, "error": msg}
        msg = "AdGuard rejected the request (HTTP %s)" % e.code
        if e.code == 401:
            msg = "AdGuard login failed — check username and password"
        return {"ok": False, "error": msg}
    except Exception as e:
        return {"ok": False, "error": str(e)[:200]}


def _insert_events(data_dir, events):
    if not events:
        return 0
    _ensure_db(data_dir)
    con = sqlite3.connect(_db_path(data_dir), timeout=30)
    try:
        rows = []
        for e in events:
            rows.append((e["source"], e["ts"], e["client_ip"], e["client_name"], e["domain"], e["qtype"],
                         e["verdict"], e["reason"], e["filter_name"], e["rule_text"], e["answer"],
                         e["upstream"], e["elapsed_ms"], e["event_key"]))
        con.executemany(
            "INSERT OR IGNORE INTO dns_queries(source,ts,client_ip,client_name,domain,qtype,verdict,reason,"
            "filter_name,rule_text,answer,upstream,elapsed_ms,event_key) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        con.commit()
        return con.total_changes
    finally:
        con.close()


def _prune(data_dir, retention_days, now=None):
    now = int(now or time.time())
    cutoff = now - int(retention_days) * DAY
    try:
        con = sqlite3.connect(_db_path(data_dir), timeout=30)
        try:
            con.execute("DELETE FROM dns_queries WHERE ts < ?", (cutoff,))
            con.commit()
        finally:
            con.close()
    except Exception:
        pass


def poll_once(data_dir, force=False):
    """Poll the configured provider once, store normalized events and update status."""
    with _POLL_LOCK:
        cfg = load_config(data_dir)
        if not cfg.get("enabled") or not cfg.get("url"):
            return {"ok": False, "error": "DNS filtering is not enabled"}
        provider = str(cfg.get("provider") or "adguard").lower()
        if provider == "diversion":
            _set_status(data_dir, {"last_error": "Diversion support is coming soon"})
            return {"ok": False, "error": "Diversion support is coming soon"}
        now = int(time.time())
        try:
            res = _pihole_poll(cfg) if provider == "pihole" else _adguard_poll(cfg)
            events = res["events"]
            if not cfg.get("store_allowed"):
                events = [e for e in events if e.get("verdict") in ("blocked", "rewrite")]
            added = _insert_events(data_dir, events)
            _meta_set(data_dir, "stats", json.dumps(res["stats"]))
            _meta_set(data_dir, "stats_at", str(now))
            _set_status(data_dir, {
                "last_poll": now, "last_ok": now, "last_error": "",
                "version": res["status"].get("version") or "",
                "running": bool(res["status"].get("running")),
                "protection_enabled": bool(res["status"].get("protection_enabled")),
                "events_added": added,
            })
            _prune(data_dir, cfg.get("raw_retention_days") or 90, now)
            # A successful poll is also a good moment to refresh the DNS version check.
            try:
                if provider == "pihole":
                    maybe_pihole_update_check(data_dir)
                else:
                    maybe_agh_update_check(data_dir)
            except Exception:
                pass
            return {"ok": True, "added": added, "events": len(events)}
        except urllib.error.HTTPError as e:
            if provider == "pihole":
                msg = "Pi-hole HTTP %s" % e.code
                if e.code in (401, 403):
                    msg = "Pi-hole login failed — check the password"
                elif e.code == 429:
                    msg = "Pi-hole is rate-limiting requests — wait a minute"
            else:
                msg = "AdGuard HTTP %s" % e.code
                if e.code == 401:
                    msg = "AdGuard login failed — check username and password"
            _set_status(data_dir, {"last_poll": now, "last_error": msg})
            return {"ok": False, "error": msg}
        except Exception as e:
            _set_status(data_dir, {"last_poll": now, "last_error": str(e)[:200]})
            return {"ok": False, "error": str(e)[:200]}


def poll_loop(data_dir):
    """Background polling loop; sleeps for the configured interval."""
    while True:
        try:
            cfg = load_config(data_dir)
            if cfg.get("enabled") and cfg.get("url"):
                poll_once(data_dir)
            time.sleep(max(15, int(cfg.get("poll_interval") or 60)))
        except Exception:
            time.sleep(30)


# ---------------------------------------------------------------- DNS source version check

AGH_RELEASE_URL = "https://api.github.com/repos/AdguardTeam/AdGuardHome/releases/latest"
AGH_RELEASES_PAGE = "https://github.com/AdguardTeam/AdGuardHome/releases"
AGH_UPDATE_INTERVAL = 21600


def _ver_tuple(value):
    parts = re.findall(r"\d+", str(value or ""))
    return tuple(int(x) for x in (parts + ["0", "0", "0"])[:3]) if parts else ()


def _agh_update_path(data_dir):
    return os.path.join(data_dir, "agh_update.json")


def read_agh_update(data_dir):
    try:
        with open(_agh_update_path(data_dir), encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def maybe_agh_update_check(data_dir, force=False, now=None):
    """Check the latest stable AdGuard Home release when it is the enabled DNS source."""
    cfg = load_config(data_dir)
    if str(cfg.get("provider") or "adguard") != "adguard" or not cfg.get("enabled") or not cfg.get("url"):
        return read_agh_update(data_dir)
    now = int(now or time.time())
    prev = read_agh_update(data_dir)
    if not force and prev and prev.get("checked_at"):
        retry = 900 if prev.get("ok") is False else AGH_UPDATE_INTERVAL
        if now - int(prev.get("checked_at") or 0) < retry:
            return prev
    current = str(_status(data_dir).get("version") or "").strip()
    try:
        req = urllib.request.Request(AGH_RELEASE_URL, headers={
            "User-Agent": "ARGUS/1.0 (self-hosted ASUS router dashboard)",
            "Accept": "application/vnd.github+json",
        })
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read(262144).decode("utf-8", "replace"))
        latest = str(data.get("tag_name") or "").strip().lstrip("vV")
        if not latest:
            raise ValueError("no tag_name in AdGuard Home release response")
        res = {"checked_at": now, "ok": True, "current": current, "latest": latest,
               "url": str(data.get("html_url") or AGH_RELEASES_PAGE),
               "published_at": str(data.get("published_at") or ""), "error": None,
               "update_available": bool(current and _ver_tuple(latest) > _ver_tuple(current))}
    except Exception as e:
        res = dict(prev or {"current": current, "latest": "", "url": AGH_RELEASES_PAGE,
                            "published_at": "", "update_available": False})
        res.update({"checked_at": now, "ok": False, "current": current, "error": str(e)[:200]})
    try:
        _atomic_write(_agh_update_path(data_dir), json.dumps(res).encode())
    except Exception:
        pass
    return res


PIHOLE_RELEASE_URL = "https://api.github.com/repos/pi-hole/pi-hole/releases/latest"
PIHOLE_RELEASES_PAGE = "https://github.com/pi-hole/pi-hole/releases"
PIHOLE_UPDATE_INTERVAL = 21600


def _pihole_update_path(data_dir):
    return os.path.join(data_dir, "pihole_update.json")


def read_pihole_update(data_dir):
    try:
        with open(_pihole_update_path(data_dir), encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def maybe_pihole_update_check(data_dir, force=False, now=None):
    """Check the latest stable Pi-hole release when it is the enabled DNS source."""
    cfg = load_config(data_dir)
    if str(cfg.get("provider") or "adguard") != "pihole" or not cfg.get("enabled") or not cfg.get("url"):
        return read_pihole_update(data_dir)
    now = int(now or time.time())
    prev = read_pihole_update(data_dir)
    if not force and prev and prev.get("checked_at"):
        retry = 900 if prev.get("ok") is False else PIHOLE_UPDATE_INTERVAL
        if now - int(prev.get("checked_at") or 0) < retry:
            return prev
    current = str(_status(data_dir).get("version") or "").strip()
    try:
        req = urllib.request.Request(PIHOLE_RELEASE_URL, headers={
            "User-Agent": "ARGUS/1.0 (self-hosted ASUS router dashboard)",
            "Accept": "application/vnd.github+json",
        })
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read(262144).decode("utf-8", "replace"))
        latest = str(data.get("tag_name") or "").strip().lstrip("vV")
        if not latest:
            raise ValueError("no tag_name in Pi-hole release response")
        res = {"checked_at": now, "ok": True, "current": current, "latest": latest,
               "url": str(data.get("html_url") or PIHOLE_RELEASES_PAGE),
               "published_at": str(data.get("published_at") or ""), "error": None,
               "update_available": bool(current and _ver_tuple(latest) > _ver_tuple(current))}
    except Exception as e:
        res = dict(prev or {"current": current, "latest": "", "url": PIHOLE_RELEASES_PAGE,
                            "published_at": "", "update_available": False})
        res.update({"checked_at": now, "ok": False, "current": current, "error": str(e)[:200]})
    try:
        _atomic_write(_pihole_update_path(data_dir), json.dumps(res).encode())
    except Exception:
        pass
    return res


def project_update_info(data_dir):
    """Update-tab card for the single enabled DNS source; hidden unless enabled + configured."""
    cfg = load_config(data_dir)
    provider = str(cfg.get("provider") or "adguard").lower()
    if not cfg.get("enabled") or not cfg.get("url") or provider not in ("adguard", "pihole"):
        return {"enabled": False}
    if provider == "pihole":
        res = read_pihole_update(data_dir) or {}
        current = str(_status(data_dir).get("version") or res.get("current") or "").strip().lstrip("vV")
        latest = str(res.get("latest") or "").strip().lstrip("vV")
        return {
            "enabled": True,
            "id": "pihole",
            "name": "Pi-hole",
            "current": current,
            "latest": latest,
            "update_available": bool(current and latest and _ver_tuple(latest) > _ver_tuple(current)),
            "checked_at": res.get("checked_at"),
            "ok": res.get("ok"),
            "error": res.get("error"),
            "url": res.get("url") or PIHOLE_RELEASES_PAGE,
            "interval": PIHOLE_UPDATE_INTERVAL,
            "source": "github.com/pi-hole/pi-hole",
        }
    res = read_agh_update(data_dir) or {}
    current = str(_status(data_dir).get("version") or res.get("current") or "").strip().lstrip("vV")
    latest = str(res.get("latest") or "").strip().lstrip("vV")
    return {
        "enabled": True,
        "id": "adguard",
        "name": "AdGuard Home",
        "current": current,
        "latest": latest,
        "update_available": bool(current and latest and _ver_tuple(latest) > _ver_tuple(current)),
        "checked_at": res.get("checked_at"),
        "ok": res.get("ok"),
        "error": res.get("error"),
        "url": res.get("url") or AGH_RELEASES_PAGE,
        "interval": AGH_UPDATE_INTERVAL,
        "source": "github.com/AdguardTeam/AdGuardHome",
    }


# ---------------------------------------------------------------- read API

def _dict_counts(items, key, limit=10):
    out = []
    for it in (items or [])[:limit]:
        if isinstance(it, dict) and len(it) == 1:
            k, v = next(iter(it.items()))
            out.append({key: str(k), "hits": int(v)})
    return out


def _summary_from_stats(stats):
    queries = int(stats.get("num_dns_queries") or 0)
    blocked = int(stats.get("num_blocked_filtering") or 0)
    return {
        "queries": queries,
        "blocked": blocked,
        "block_rate": round((blocked / queries * 100.0), 1) if queries else 0.0,
        "top_blocked": _dict_counts(stats.get("top_blocked_domains"), "domain", 12),
        "top_queried": _dict_counts(stats.get("top_queried_domains"), "domain", 12),
        "top_clients": _dict_counts(stats.get("top_clients"), "client", 12),
    }


def investigate(data_dir, text=None, ips=None, limit=50, client_names=None):
    """Return DNS events matching a searched IP/MAC (via its IPs) or free-text query."""
    if not os.path.exists(_db_path(data_dir)):
        return []
    client_names = client_names or {}
    con = sqlite3.connect(_db_path(data_dir), timeout=20)
    con.row_factory = sqlite3.Row
    try:
        cols = ("ts,client_ip,client_name,domain,qtype,verdict,reason,filter_name,rule_text,answer,upstream")
        if ips:
            ips = [str(x) for x in ips if x]
            if not ips:
                return []
            marks = ",".join("?" for _ in ips)
            rows = con.execute("SELECT " + cols + " FROM dns_queries WHERE client_ip IN (" + marks + ") ORDER BY ts DESC LIMIT ?",
                               ips + [max(1, min(200, int(limit or 50)))]).fetchall()
        else:
            like = "%" + str(text or "").strip().lower() + "%"
            rows = con.execute(
                "SELECT " + cols + " FROM dns_queries WHERE lower(domain) LIKE ? OR lower(coalesce(client_name,'')) LIKE ? "
                "OR client_ip LIKE ? OR lower(coalesce(filter_name,'')) LIKE ? OR lower(coalesce(rule_text,'')) LIKE ? "
                "OR lower(coalesce(reason,'')) LIKE ? OR lower(coalesce(answer,'')) LIKE ? ORDER BY ts DESC LIMIT ?",
                (like, like, like, like, like, like, like, max(1, min(200, int(limit or 50))))).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            if not d.get("client_name"):
                d["client_name"] = client_names.get(d.get("client_ip") or "", "")
            out.append(d)
        return out
    finally:
        con.close()


def payload(data_dir, search="", client="", verdict="", limit=100, from_ts=None, to_ts=None, client_names=None):
    """Build the DNS tab payload from cached stats + stored normalized events."""
    client_names = client_names or {}
    state = public_state(data_dir)
    cfg = state["config"]
    out = {
        "generated_at": int(time.time()),
        "enabled": bool(cfg.get("enabled")),
        "config": cfg,
        "providers": state["providers"],
        "status": state["status"],
        "summary": None,
        "top_blocked": [],
        "top_queried": [],
        "top_clients": [],
        "filters": [],
        "recent": [],
        "series": [],
        "tracked_from": None,
        "search": search,
        "client": client,
        "verdict": verdict,
    }
    raw_stats = _meta_get(data_dir, "stats") or "{}"
    try:
        stats = json.loads(raw_stats)
    except Exception:
        stats = {}
    if not cfg.get("enabled"):
        return out
    summary = _summary_from_stats(stats)
    out["summary"] = summary
    out["top_blocked"] = summary["top_blocked"]
    out["top_queried"] = summary["top_queried"]
    out["top_clients"] = summary["top_clients"]
    for c in out["top_clients"]:
        c["name"] = client_names.get(c.get("client") or "", "") or ""
    out["stats_at"] = int(_meta_get(data_dir, "stats_at") or 0)
    if not os.path.exists(_db_path(data_dir)):
        return out
    now = int(time.time())
    to_ts = int(to_ts) if to_ts is not None else now
    from_ts = int(from_ts) if from_ts is not None else (to_ts - DAY)
    active_source = str(cfg.get("provider") or "adguard").lower()
    try:
        con = sqlite3.connect(_db_path(data_dir), timeout=20)
        con.row_factory = sqlite3.Row
        try:
            row = con.execute("SELECT min(ts) FROM dns_queries WHERE source=?", (active_source,)).fetchone()
            out["tracked_from"] = row[0] if row else None
            # Map top-client IPs to hostnames using ARGUS clients first, then stored provider names.
            for c in out["top_clients"]:
                if not c.get("name"):
                    row2 = con.execute(
                        "SELECT client_name FROM dns_queries WHERE client_ip=? AND source=? AND client_name<>'' LIMIT 1",
                        (c.get("client") or "", active_source)).fetchone()
                    if row2 and row2[0]:
                        c["name"] = row2[0]
            # Summary distinct-domain count from stored blocked queries.
            row = con.execute("SELECT count(DISTINCT domain) FROM dns_queries WHERE verdict='blocked' AND source=?", (active_source,)).fetchone()
            summary["blocked_domains"] = int(row[0] or 0)
            # Filter/reason breakdown for stored blocked queries.
            for r in con.execute(
                    "SELECT coalesce(nullif(filter_name,''), nullif(reason,''), 'Filtered') AS name, count(*) c "
                    "FROM dns_queries WHERE verdict='blocked' AND source=? AND ts BETWEEN ? AND ? "
                    "GROUP BY name ORDER BY c DESC LIMIT 10", (active_source, from_ts, to_ts)).fetchall():
                out["filters"].append({"name": r["name"], "hits": int(r["c"])})
            # Simple hourly/daily buckets for future charts and the table meta.
            bucket = 3600 if (to_ts - from_ts) <= 7 * DAY else DAY
            series = {}
            for r in con.execute(
                    "SELECT (ts / ?) * ? AS b, verdict, count(*) c FROM dns_queries "
                    "WHERE source=? AND ts BETWEEN ? AND ? GROUP BY b, verdict ORDER BY b", (bucket, bucket, active_source, from_ts, to_ts)):
                series.setdefault(int(r["b"]), {"t": int(r["b"]), "blocked": 0, "rewrite": 0})
                if r["verdict"] in ("blocked", "rewrite"):
                    series[int(r["b"])][r["verdict"]] = int(r["c"])
            out["series"] = [series[k] for k in sorted(series)]
            where = ["source = ?", "ts BETWEEN ? AND ?"]
            args = [active_source, from_ts, to_ts]
            if search:
                q = "%" + str(search).strip().lower() + "%"
                where.append("(lower(domain) LIKE ? OR client_ip LIKE ? OR lower(client_name) LIKE ? OR lower(rule_text) LIKE ?)")
                args.extend([q, q, q, q])
            if client:
                where.append("client_ip = ?")
                args.append(str(client).strip())
            if verdict in ("blocked", "allowed", "rewrite"):
                where.append("verdict = ?")
                args.append(verdict)
            args.append(max(1, min(500, int(limit if limit is not None else 100))))
            sql = ("SELECT ts,client_ip,client_name,domain,qtype,verdict,reason,filter_name,rule_text,answer,upstream,elapsed_ms "
                   "FROM dns_queries WHERE " + " AND ".join(where) + " ORDER BY ts DESC LIMIT ?")
            out["recent"] = [dict(r) for r in con.execute(sql, args).fetchall()]
            for r in out["recent"]:
                if not r.get("client_name"):
                    r["client_name"] = client_names.get(r.get("client_ip") or "", "")
        finally:
            con.close()
    except Exception:
        pass
    return out
