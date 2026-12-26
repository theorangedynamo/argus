"""Skynet firewall dashboard — server.

Collector thread (every 30 s):
  * snapshots the router's Skynet history.db over ssh (sqlite3 .backup),
  * syncs every row/column into the long-term store /data/skynet.db (store.py),
  * keeps Skynet's ban lists + ipdeny country zones fresh,
  * rebuilds daily rollups and prunes anything older than RETENTION_DAYS (default 182).
HTTP: one static page, /world.js, /healthz and /api/overview?from=&to= (range queries).
"""
import bisect
import csv
import gzip
import hashlib
import hmac
import html as html_lib
import io
import ipaddress
import json
import logging
import secrets
import os
import re
import shutil
import smtplib
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import traceback
from email.message import EmailMessage
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import base64

import auth as argus_auth
import dns_service
import crowdsec_service
import mcp_service
from store import Store, day_floor, DAY, purge_before

DATA = os.environ.get("DATA", "/data")
if DATA.rstrip("/") != "/data":
    DATA = DATA.rstrip("/")


def _read_argus_version():
    v = os.environ.get("ARGUS_VERSION", "").strip()
    if not v:
        try:
            v = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "VERSION"), encoding="utf-8").read().strip()
        except Exception:
            v = ""
    return v.lstrip("vV") or "dev"


APP_VERSION = _read_argus_version()
DB_PATH = os.path.join(DATA, "history.db")
DEV_PATH = os.path.join(DATA, "devices.txt")
LISTS_DIR = os.path.join(DATA, "lists")
COUNTRY_DB = os.path.join(DATA, "ipdeny-zones.tar.gz")
COUNTRY_DB_URL = "https://www.ipdeny.com/ipblocks/data/countries/all-zones.tar.gz"
COUNTRY_DB_INTERVAL = int(os.environ.get("COUNTRY_DB_INTERVAL", str(7 * 86400)))
STORE_PATH = os.path.join(DATA, "skynet.db")
STATUS = os.path.join(DATA, "status.json")
PORT = int(os.environ.get("PORT", "8099"))
DEBUG = os.environ.get("ARGUS_DEBUG", "").strip().lower() in ("1", "true", "yes", "on")
DEMO = os.environ.get("ARGUS_DEMO", "").strip().lower() in ("1", "true", "yes", "on")
TURNSTILE_SITE_KEY = os.environ.get("ARGUS_TURNSTILE_SITE_KEY", "").strip()
TURNSTILE_SECRET = os.environ.get("ARGUS_TURNSTILE_SECRET_KEY", "").strip()
TURNSTILE_ENABLED = bool(TURNSTILE_SITE_KEY and TURNSTILE_SECRET)
try:
    TURNSTILE_TTL = max(300, min(2592000, int(os.environ.get("ARGUS_TURNSTILE_TTL", "43200"))))
except Exception:
    TURNSTILE_TTL = 43200
TURNSTILE_COOKIE = "argus_human"
TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
log = logging.getLogger("argus")


def log_exc(where, e):
    """Log a full traceback when ARGUS_DEBUG is on (silent otherwise)."""
    if DEBUG:
        log.exception("%s: %s", where, e)
CFG_PATH = os.path.join(DATA, "config.json")
ROUTER_JSON = os.path.join(DATA, "router.json")
SHODAN_JSON = os.path.join(DATA, "shodan.json")
EXTRAS_JSON = os.path.join(DATA, "router_extras.json")
SHODAN_INTERVAL = int(os.environ.get("SHODAN_INTERVAL", "3600"))
SKYNET_UPDATE_JSON = os.path.join(DATA, "skynet_update.json")
ARGUS_UPDATE_JSON = os.path.join(DATA, "argus_update.json")
ARGUS_UPDATE_INTERVAL = int(os.environ.get("ARGUS_UPDATE_INTERVAL", str(6 * 3600)))
ARGUS_UPDATE_CHECK = os.environ.get("ARGUS_UPDATE_CHECK", "1").strip().lower() not in ("0", "false", "no", "off")
ARGUS_UPDATE_URL = os.environ.get("ARGUS_UPDATE_URL", "https://api.github.com/repos/theorangedynamo/argus/releases/latest")
CROWDSEC_UPDATE_JSON = os.path.join(DATA, "crowdsec_update.json")
CROWDSEC_UPDATE_INTERVAL = int(os.environ.get("CROWDSEC_UPDATE_INTERVAL", str(6 * 3600)))
CROWDSEC_UPDATE_URL = os.environ.get("CROWDSEC_UPDATE_URL", "https://api.github.com/repos/crowdsecurity/crowdsec/releases/latest")
PUBLIC_BASE_URL = os.environ.get("ARGUS_PUBLIC_URL", "").strip().rstrip("/")
SKYNET_UPSTREAM_URL = "https://raw.githubusercontent.com/Adamm00/IPSet_ASUS/master/firewall.sh"
SKYNET_UPDATE_INTERVAL = int(os.environ.get("SKYNET_UPDATE_INTERVAL", "21600"))
TAILMON_UPDATE_JSON = os.path.join(DATA, "tailmon_update.json")
TAILMON_UPSTREAM_URL = "https://raw.githubusercontent.com/ViktorJp/TAILMON/main/version.txt"
TAILMON_UPDATE_INTERVAL = int(os.environ.get("TAILMON_UPDATE_INTERVAL", "21600"))
MERLIN_UPDATE_JSON = os.path.join(DATA, "merlin_update.json")
MERLIN_UPSTREAM_URL = "https://www.asuswrt-merlin.net/download"
MERLIN_UPDATE_INTERVAL = int(os.environ.get("MERLIN_UPDATE_INTERVAL", "21600"))
PUSH_ARM = os.path.join(DATA, "push_arm.json")
PUSH_STATUS = os.path.join(DATA, "push_status.json")
PUSH_INBOX = os.path.join(DATA, "push_inbox")
TAILSCALE_JSON = os.path.join(DATA, "tailscale.json")
TAILSCALE_STATUS_FILE = os.environ.get("TAILSCALE_STATUS_FILE", os.path.join(DATA, "tailscale_status.json"))
TAILSCALE_SOCKET = os.environ.get("TAILSCALE_SOCKET", "/tailscale/tailscaled.sock")
TAILNET_ROUTER_JSON = os.path.join(DATA, "tailnet_router.json")
try:
    TAILNET_TRAFFIC_INTERVAL = max(30, min(3600, int(os.environ.get("TAILNET_TRAFFIC_INTERVAL", "60"))))
except Exception:
    TAILNET_TRAFFIC_INTERVAL = 60
TAILNET_ONLY = os.environ.get("ARGUS_TAILNET_ONLY", "").strip().lower() in ("1", "true", "yes", "on")
TAILNET_LOOPBACK_NETS = [ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128")]
TAILNET_NETS = [ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48")]

# Request-origin hardening: ARGUS has no login and is meant for a trusted LAN/tailnet,
# so reject foreign Host headers (DNS rebinding) and cross-site browser writes (CSRF).
ALLOWED_HOSTS = {x.strip().lower().lstrip(".") for x in os.environ.get("ARGUS_ALLOWED_HOSTS", "").split(",") if x.strip()}
ALLOWED_HOST_SUFFIXES = ("ts.net", "local", "lan", "home.arpa")
def _build_csp_policy():
    """CSP with hashes for the two inline scripts; no 'unsafe-inline' for scripts."""
    hashes = []
    try:
        html = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html"), encoding="utf-8").read()
        for m in re.finditer(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html, re.S | re.I):
            hashes.append("'sha256-" + base64.b64encode(hashlib.sha256(m.group(1).encode("utf-8")).digest()).decode("ascii") + "'")
    except Exception:
        pass
    script_src = "'self' " + " ".join(hashes) if hashes else "'self' 'unsafe-inline'"
    connect_src = "'self'"
    frame_src = ""
    if TURNSTILE_ENABLED:
        script_src += " https://challenges.cloudflare.com"
        connect_src += " https://challenges.cloudflare.com"
        frame_src = " frame-src https://challenges.cloudflare.com;"
    return ("default-src 'self'; script-src " + script_src + "; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; font-src 'self'; connect-src " + connect_src + "; object-src 'none'; "
            "base-uri 'none'; form-action 'self';" + frame_src + " frame-ancestors 'none'")


CSP_POLICY = _build_csp_policy()


def _gate_cookie_value(exp):
    sig = hmac.new(TURNSTILE_SECRET.encode("utf-8"), ("argus-human:%d" % int(exp)).encode("utf-8"),
                   hashlib.sha256).hexdigest()
    return "%d.%s" % (int(exp), sig)


def _gate_cookie_ok(value, now=None):
    if not TURNSTILE_ENABLED:
        return True
    try:
        exp_s, sig = str(value or "").split(".", 1)
        exp = int(exp_s)
    except Exception:
        return False
    if exp < int(now if now is not None else time.time()):
        return False
    want = hmac.new(TURNSTILE_SECRET.encode("utf-8"), ("argus-human:%d" % exp).encode("utf-8"),
                    hashlib.sha256).hexdigest()
    return secrets.compare_digest(sig, want)


def _turnstile_verify(token, remote_ip=""):
    if not TURNSTILE_ENABLED or not token:
        return False, "challenge required"
    data = urllib.parse.urlencode({"secret": TURNSTILE_SECRET, "response": token,
                                   "remoteip": remote_ip or ""}).encode("utf-8")
    try:
        req = urllib.request.Request(TURNSTILE_VERIFY_URL, data=data,
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        with urllib.request.urlopen(req, timeout=10) as r:
            out = json.loads(r.read().decode("utf-8", "replace"))
    except Exception as e:
        log.warning("turnstile verify failed: %s", e)
        return False, "verification service unavailable"
    if not out.get("success"):
        return False, ",".join(out.get("error-codes") or []) or "challenge failed"
    return True, ""


_GATE_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Verify you are human | ARGUS demo</title>
<style>
:root { --bg:#06101f; --card:#0e1e38; --line:rgba(138,180,255,.2); --ink:#eaf3ff; --muted:#96a9c8; --cyan:#22d3ee; }
* { box-sizing:border-box; }
body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; padding:24px; font-family:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif; background:radial-gradient(circle at 50% 0%,rgba(34,211,238,.12),transparent 40%),var(--bg); color:var(--ink); line-height:1.5; }
.gate { width:100%; max-width:460px; background:var(--card); border:1px solid var(--line); border-radius:16px; padding:28px; box-shadow:0 24px 60px rgba(0,0,0,.35); }
.brand { display:flex; align-items:center; gap:10px; font-weight:800; letter-spacing:.22em; font-size:13px; color:var(--cyan); margin-bottom:18px; }
.brand svg { width:30px; height:auto; }
h1 { font-size:25px; line-height:1.15; margin:0 0 10px; letter-spacing:-.01em; }
p { color:var(--muted); font-size:14px; margin:0 0 18px; }
.err { display:none; background:rgba(255,107,122,.1); border:1px solid rgba(255,107,122,.4); color:#ffb4bd; border-radius:9px; padding:10px 12px; font-size:13px; margin-bottom:14px; }
.err.on { display:block; }
form { display:grid; gap:14px; }
.cf-turnstile { min-height:66px; }
button { cursor:pointer; border:0; border-radius:9px; padding:12px 16px; font-weight:800; font-size:14px; background:linear-gradient(180deg,#2bd8f0,#209dcc); color:#041321; }
button:hover { filter:brightness(1.06); }
.foot { font-size:12px; margin:16px 0 0; color:#8fa4c4; }
.foot a { color:var(--cyan); text-decoration:none; }
</style>
</head>
<body>
<div class="gate">
  <div class="brand"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 220" aria-hidden="true"><path d="M100 10 L178 37 V106 C178 153 146 187 100 208 C54 187 22 153 22 106 V37 Z" fill="#0b4da8" stroke="#fff" stroke-width="8"/><circle cx="100" cy="108" r="30" fill="none" stroke="#22d3ee" stroke-width="4"/><circle cx="100" cy="108" r="8" fill="#fff"/></svg>ARGUS</div>
  <h1>Verify you are human</h1>
  <p>This public demo uses synthetic data. Complete the quick check to open the demo.</p>
  <div class="err __ERR_CLASS__">__ERROR__</div>
  <form method="POST" action="/gate">
    <div class="cf-turnstile" data-sitekey="__SITEKEY__" data-theme="dark" data-action="argus_demo"></div>
    <button type="submit">Continue to the demo</button>
  </form>
  <noscript><p style="margin-top:14px">JavaScript is required for the Cloudflare Turnstile check.</p></noscript>
  <p class="foot">Protected by Cloudflare Turnstile. <a href="https://github.com/theorangedynamo/argus">Back to ARGUS</a></p>
</div>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
</body>
</html>
"""


def _turnstile_gate_html(error=""):
    err = html_lib.escape(str(error or ""))
    return (_GATE_HTML.replace("__SITEKEY__", html_lib.escape(TURNSTILE_SITE_KEY, quote=True))
            .replace("__ERR_CLASS__", "on" if err else "")
            .replace("__ERROR__", err))


def _parse_hostport(value):
    value = (value or "").strip().lower()
    if not value or any(c in value for c in "/@\\ \t\r\n"):
        return None, None
    try:
        u = urllib.parse.urlsplit("//" + value)
        return (u.hostname or "").lower().rstrip(".") or None, u.port
    except Exception:
        return None, None


def _host_allowed(host_header):
    hn, _port = _parse_hostport(host_header)
    if not hn:
        return False
    if hn == "localhost":
        return True
    try:
        ipaddress.ip_address(hn)
        return True
    except Exception:
        pass
    if hn in ALLOWED_HOSTS:
        return True
    if any(hn.endswith("." + s) for s in ALLOWED_HOST_SUFFIXES):
        return True
    if ALLOWED_HOSTS and any(hn.endswith("." + s) for s in ALLOWED_HOSTS):
        return True
    if "." not in hn:
        return True
    return False

# Runtime configuration: env vars give the defaults, data/config.json (written by the
# Setup tab) overrides them without a rebuild. Router SSH target, Skynet folder, poll
# interval, list refresh interval and retention can all be changed from the page.
DEFAULTS = {
    "router_host": os.environ.get("ROUTER_HOST", "192.168.1.1"),
    "ssh_port": int(os.environ.get("ROUTER_SSH_PORT", "22")),
    "ssh_user": os.environ.get("ROUTER_USER", "admin"),
    "ssh_key": os.environ.get("SSH_KEY", "/ssh/argus_key"),
    "skynet_dir": os.environ.get("SKYNET_DIR", ""),
    "pull_interval": int(os.environ.get("PULL_INTERVAL", "30")),
    "lists_interval": int(os.environ.get("LISTS_INTERVAL", "1800")),
    "retention_days": int(os.environ.get("RETENTION_DAYS", "365")),
    "auto_cleanup": os.environ.get("AUTO_CLEANUP", "1").strip().lower() not in ("0", "false", "no", "off"),
    "connection_mode": os.environ.get("CONNECTION_MODE", "pull").strip().lower(),
    "shodan_enabled": os.environ.get("SHODAN_ENABLED", "0").strip().lower() in ("1", "true", "on", "yes"),
    "update_check": os.environ.get("UPDATE_CHECK", "1").strip().lower() not in ("0", "false", "no", "off"),
    "push_url": os.environ.get("PUSH_URL", ""),
    "push_token": os.environ.get("PUSH_TOKEN", ""),
}
CFG_KEYS = list(DEFAULTS)
CFG_LOCK = threading.Lock()
CONFIG = dict(DEFAULTS)
SKYNET_DIR = DEFAULTS["skynet_dir"]
_wake = threading.Event()


def _parse_nets(val, default):
    out = []
    for part in re.split(r"[,\s]+", val if val else default):
        if not part:
            continue
        try:
            out.append(ipaddress.ip_network(part, strict=False))
        except Exception:
            pass
    return out


def _ip_in_nets(ip, nets):
    try:
        a = ipaddress.ip_address(ip)
    except Exception:
        return False
    for n in nets:
        if a.version == n.version and a in n:
            return True
    return False


TAILNET_ALLOW_NETS = _parse_nets(os.environ.get("ARGUS_TAILNET_ALLOW", ""), "100.64.0.0/10,127.0.0.0/8,::1/128")
TRUSTED_PROXY_NETS = _parse_nets(os.environ.get("ARGUS_TRUSTED_PROXIES", ""), "127.0.0.0/8,::1/128,172.16.0.0/12")


def _safe_skynet_dir(p):
    return bool(p) and p.startswith("/") and ".." not in p and all(c.isalnum() or c in "/._-" for c in p)


def _valid_host(v):
    return bool(v) and len(v) <= 253 and re.match(r"^[A-Za-z0-9]([A-Za-z0-9.\-]*[A-Za-z0-9])?$", v) is not None


def _valid_user(v):
    return bool(v) and len(v) <= 64 and re.match(r"^[A-Za-z0-9_.\-]+$", v) is not None


def _valid_keypath(v):
    return bool(v) and v.startswith("/") and len(v) <= 400 and ".." not in v and all(c.isalnum() or c in "/._-" for c in v)


CFG_LIMITS = {"ssh_port": (1, 65535), "pull_interval": (5, 3600),
              "lists_interval": (60, 86400), "retention_days": (1, 3650)}
MAX_TS = 9999999999  # far-future guard; keeps SQLite integers in range
MAX_JSON_BODY = 1024 * 1024  # cap normal JSON POST bodies before reading them


def _bad_range(from_ts, to_ts):
    if from_ts is not None and not (0 <= from_ts <= MAX_TS):
        return True
    if to_ts is not None and not (0 <= to_ts <= MAX_TS):
        return True
    return from_ts is not None and to_ts is not None and from_ts >= to_ts


def validate_config(patch):
    """Validate a partial config dict -> (clean dict, error or None)."""
    out = {}
    for k, v in (patch or {}).items():
        if k not in CFG_KEYS:
            continue
        if k == "router_host":
            v = str(v).strip()
            if not _valid_host(v):
                return None, "Router address must be a hostname or IPv4 address"
            out[k] = v
        elif k == "ssh_user":
            v = str(v).strip()
            if not _valid_user(v):
                return None, "SSH user may only contain letters, digits, dot, dash and underscore"
            out[k] = v
        elif k == "ssh_key":
            v = str(v).strip()
            if not v:
                continue  # blank = keep the configured key
            if not _valid_keypath(v):
                return None, "Key path must be an absolute path (letters, digits, / . _ - only)"
            out[k] = v
        elif k == "skynet_dir":
            v = str(v).strip()
            if v and not _safe_skynet_dir(v):
                return None, "Skynet folder must be an absolute path, or blank to auto-detect"
            out[k] = v
        elif k == "connection_mode":
            v = str(v).strip().lower()
            if v not in ("pull", "push"):
                return None, "connection_mode must be pull or push"
            out[k] = v
        elif k == "push_url":
            v = str(v).strip().rstrip("/")
            if v and not re.match(r"^https?://[A-Za-z0-9][A-Za-z0-9.\-]*(:\d{1,5})?(/[A-Za-z0-9._\-/]*)?$", v):
                return None, "Push address must be a plain http(s) URL like http://192.168.1.10:8099"
            out[k] = v
        elif k == "push_token":
            v = str(v).strip()
            if v and not re.fullmatch(r"[0-9a-f]{32,64}", v):
                return None, "invalid push token"
            out[k] = v
        elif k in ("auto_cleanup", "shodan_enabled", "update_check"):
            if isinstance(v, bool):
                out[k] = v
            elif str(v).strip().lower() in ("1", "true", "on", "yes"):
                out[k] = True
            elif str(v).strip().lower() in ("0", "false", "no", "off", ""):
                out[k] = False
            else:
                return None, "%s must be true or false" % k
        else:
            try:
                iv = int(v)
            except Exception:
                return None, "%s must be a number" % k
            lo, hi = CFG_LIMITS[k]
            if not (lo <= iv <= hi):
                return None, "%s must be between %d and %d" % (k, lo, hi)
            out[k] = iv
    return out, None


def load_config():
    global CONFIG, SKYNET_DIR
    cfgd = dict(DEFAULTS)
    if os.path.isfile(CFG_PATH):
        try:
            saved = json.load(open(CFG_PATH))
            clean, err = validate_config({k: saved[k] for k in CFG_KEYS if k in saved})
            if clean is not None and not err:
                cfgd.update(clean)
        except Exception:
            pass
    with CFG_LOCK:
        CONFIG.clear()
        CONFIG.update(cfgd)
    SKYNET_DIR = cfgd.get("skynet_dir") if _safe_skynet_dir(cfgd.get("skynet_dir")) else ""
    return cfgd


def cfg():
    with CFG_LOCK:
        return dict(CONFIG)


def save_config(patch):
    """Validate + persist a partial config -> (new config dict, error)."""
    clean, err = validate_config(patch)
    if err:
        return None, err
    with CFG_LOCK:
        newcfg = dict(CONFIG)
        newcfg.update(clean)
        atomic_write(CFG_PATH, (json.dumps(newcfg, indent=2, sort_keys=True) + "\n").encode())
        CONFIG.clear()
        CONFIG.update(newcfg)
    return newcfg, None


def apply_runtime_config(clean, saved_cfg=None):
    """Apply changed connection settings to the running collector immediately."""
    global SKYNET_DIR, _lists_at
    if "skynet_dir" in (clean or {}):
        sd = clean.get("skynet_dir") or ""
        SKYNET_DIR = sd if _safe_skynet_dir(sd) else ""
    if any(k in (clean or {}) for k in ("router_host", "ssh_port", "ssh_user", "ssh_key", "skynet_dir", "connection_mode")):
        _lists_at = 0
        with _ov_lock:
            _ov_cache.clear()
        try:
            if os.path.exists(ROUTER_JSON):
                os.remove(ROUTER_JSON)
        except Exception:
            pass
    _wake.set()


def ssh_base(override=None):
    c = cfg()
    if override:
        c.update(override)
    return [
        "ssh", "-i", c["ssh_key"],
        "-p", str(c["ssh_port"]),
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "UserKnownHostsFile=" + os.path.join(DATA, "known_hosts"),
        "-o", "ConnectTimeout=8",
        "-o", "LogLevel=ERROR",
        "%s@%s" % (c["ssh_user"], c["router_host"]),
    ]


def key_info(path):
    """Only reports whether a key file exists — key material/details are never exposed."""
    return {"exists": bool(path and os.path.isfile(path))}


PROBE_CMD = (
    "sk=$(grep -oE 'skynetloc=[^ ]+' /jffs/scripts/firewall-start 2>/dev/null | head -1 | cut -d= -f2); "
    "[ -z \"$sk\" ] && for d in /tmp/mnt/*/skynet; do [ -f \"$d/history.db\" ] && sk=\"$d\" && break; done; "
    "echo \"skynetloc=$sk\"; "
    "echo \"model=$(nvram get productid 2>/dev/null)\"; "
    "echo \"firmware=$(nvram get webs_state_info 2>/dev/null)\"; "
    "echo \"history_db=$([ -n \"$sk\" ] && [ -f \"$sk/history.db\" ] && echo yes || echo no)\"; "
    "echo \"settings_js=$([ -n \"$sk\" ] && [ -f \"$sk/webui/settings.js\" ] && echo yes || echo no)\"; "
    "echo \"lists=$([ -n \"$sk\" ] && [ -d \"$sk/lists\" ] && echo yes || echo no)\"; "
    "echo \"sqlite=$(which sqlite3 >/dev/null 2>&1 && echo yes || echo no)\""
)


def probe_router(override=None, timeout=20):
    """Run PROBE_CMD over ssh with the current (or overridden) connection settings."""
    t0 = time.time()
    c = cfg()
    if override:
        c.update(override)
    key = key_info(c["ssh_key"])
    if not key["exists"]:
        return {"ok": False, "error": "SSH key not found at %s" % c["ssh_key"], "ms": 0}
    try:
        p = subprocess.run(ssh_base(override) + [PROBE_CMD], capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "SSH connection timed out after %ds" % timeout,
                "ms": int((time.time() - t0) * 1000)}
    except FileNotFoundError:
        return {"ok": False, "error": "ssh client not available in this container", "ms": 0}
    ms = int((time.time() - t0) * 1000)
    if p.returncode != 0:
        err = p.stderr.decode("utf-8", "replace").strip()[:400] or ("ssh exit %d" % p.returncode)
        return {"ok": False, "error": err, "ms": ms}
    vals = {}
    for line in p.stdout.decode("utf-8", "replace").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            vals[k.strip()] = v.strip()
    warnings = []
    if vals.get("history_db") != "yes":
        warnings.append("history.db not found in %s — is Skynet v9 installed with Packet Logging enabled?" % (vals.get("skynetloc") or "the Skynet folder"))
    if vals.get("settings_js") != "yes":
        warnings.append("webui/settings.js not found — Skynet's WebUI files may be missing")
    if vals.get("lists") != "yes":
        warnings.append("lists/ folder not found — filter attribution chips will be empty")
    if vals.get("sqlite") != "yes":
        warnings.append("sqlite3 not found on the router — history.db snapshots need it")
    return {"ok": True, "ms": ms, "skynetloc": vals.get("skynetloc", ""), "model": vals.get("model", ""),
            "firmware": vals.get("firmware", ""), "files": {
                "history_db": vals.get("history_db") == "yes",
                "settings_js": vals.get("settings_js") == "yes",
                "lists": vals.get("lists") == "yes",
                "sqlite3": vals.get("sqlite") == "yes",
            }, "warnings": warnings}


def human_bytes(n):
    try:
        n = float(n)
    except Exception:
        return "0 B"
    for u in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or u == "TB":
            return ("%d %s" % (n, u)) if u == "B" else ("%.1f %s" % (n, u))
        n /= 1024.0
    return "%.1f TB" % n


def storage_info():
    """Database size + retention facts for the Setup tab."""
    info = {"db_bytes": 0, "db_human": "0 B", "wal_bytes": 0, "events": 0,
            "oldest_ts": None, "newest_ts": None}
    try:
        if os.path.isfile(STORE_PATH):
            info["db_bytes"] = os.path.getsize(STORE_PATH)
            wal = STORE_PATH + "-wal"
            if os.path.isfile(wal):
                info["wal_bytes"] = os.path.getsize(wal)
            con = sqlite3.connect("file:" + STORE_PATH + "?mode=ro", uri=True, timeout=15)
            try:
                info["events"] = int(con.execute("SELECT count(*) FROM events").fetchone()[0])
                ev_min, ev_max = con.execute("SELECT min(ts), max(ts) FROM events").fetchone()
                hr_min = con.execute("SELECT min(hour) FROM hours").fetchone()[0]
                days_min = con.execute("SELECT min(day) FROM days").fetchone()[0]
                olds = [x for x in (ev_min, hr_min, days_min) if x is not None]
                news = [x for x in (ev_max, hr_min, ev_max) if x is not None]
                info["oldest_ts"] = int(min(olds)) if olds else None
                info["newest_ts"] = int(ev_max) if ev_max is not None else (int(hr_min) if hr_min is not None else None)
                info["event_oldest_ts"] = int(ev_min) if ev_min is not None else None
                info["hours_oldest_ts"] = int(hr_min) if hr_min is not None else None
            finally:
                con.close()
    except Exception as e:
        info["error"] = str(e)[:200]
    info["db_human"] = human_bytes(info["db_bytes"])
    return info


def _extract_js_var(text, name):
    """Parse one `var NAME = <literal>;` value out of settings.js without parsing the rest."""
    if not text:
        return None
    m = re.search(r"(?:^|[\n;])\s*var\s+" + re.escape(name) + r"\s*=\s*", text)
    if not m:
        return None
    try:
        return _JP(text, m.end()).val()
    except Exception:
        return None


def router_history_info():
    """Skynet's own history metadata (from the latest settings.js snapshot): detail/trend window,
    whether the router-side store is limited, and whether Packet Logging is on."""
    out = {}
    try:
        if not os.path.isfile(STORE_PATH):
            return out
        con = sqlite3.connect("file:" + STORE_PATH + "?mode=ro", uri=True, timeout=10)
        try:
            row = con.execute("SELECT json FROM settings_history ORDER BY at DESC LIMIT 1").fetchone()
        finally:
            con.close()
        h = _extract_js_var(row[0], "SkynetHistory") if row else None
        if not isinstance(h, dict):
            return out
        for k in ("available", "logging", "limited", "detailDays", "trendDays", "earliest", "latest", "collected"):
            if k in h:
                out[k] = h[k]
    except Exception:
        return {}
    return out




# ---------------------------------------------------------------- Shodan InternetDB (WAN exposure)
def _is_public_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version != 4:
        return False
    if a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a.is_unspecified:
        return False
    if a in ipaddress.ip_network("100.64.0.0/10"):
        return False  # CGNAT / carrier-grade NAT: not reachable as this address from the internet
    return True


def current_wan_ip():
    """Return (ip, is_public) from the router summary (router.json), private-less preferred."""
    ips = []
    try:
        r = json.load(open(ROUTER_JSON))
        for w in r.get("wans") or []:
            ip = str(w.get("ip") or "").strip()
            if ip and ip != "0.0.0.0":
                ips.append(ip)
    except Exception:
        pass
    for ip in ips:
        if _is_public_ip(ip):
            return ip, True
    return (ips[0], False) if ips else ("", False)


def read_shodan():
    try:
        d = json.load(open(SHODAN_JSON))
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def fetch_internetdb(ip, now):
    out = {"ip": ip, "at": int(now), "source": "internetdb", "status": "indexed",
           "ports": [], "hostnames": [], "cpes": [], "tags": [], "vulns": []}
    req = urllib.request.Request(
        "https://internetdb.shodan.io/" + urllib.parse.quote(ip),
        headers={"User-Agent": "curl/8.5.0", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read(300000).decode("utf-8", "replace"))
        if not isinstance(data, dict):
            raise ValueError("unexpected InternetDB response")
        ports = []
        for p in data.get("ports") or []:
            try:
                ports.append(int(p))
            except Exception:
                pass
        out["ports"] = sorted(set(ports))[:120]

        def sl(v):
            return [str(x)[:140] for x in (v or []) if isinstance(x, (str, int))][:60]
        out["hostnames"] = sl(data.get("hostnames"))
        out["cpes"] = sl(data.get("cpes"))
        out["tags"] = sl(data.get("tags"))
        out["vulns"] = sl(data.get("vulns"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            out["status"] = "not_seen"
        else:
            out["status"] = "error"
            out["error"] = "Shodan InternetDB HTTP %d" % e.code
    except Exception as e:
        out["status"] = "error"
        out["error"] = str(e)[:200]
    return out


def maybe_shodan_check(force=False, now=None):
    """Hourly (and on WAN-IP change / on demand) Shodan InternetDB lookup for router.json's WAN IP."""
    now = int(now or time.time())
    enabled = bool(cfg().get("shodan_enabled"))
    if not enabled and not force:
        return read_shodan()
    ip, public = current_wan_ip()
    prev = read_shodan()
    if not ip:
        return prev
    if not public:
        res = {"ip": ip, "at": now, "source": "internetdb", "status": "skipped",
               "reason": "WAN IP is private or CGNAT — Shodan sees your ISP's edge, not this address",
               "ports": [], "hostnames": [], "cpes": [], "tags": [], "vulns": []}
        atomic_write(SHODAN_JSON, json.dumps(res).encode())
        return res
    interval = 300 if (prev and prev.get("status") == "error") else SHODAN_INTERVAL
    if not force and prev and prev.get("ip") == ip and prev.get("source") == "internetdb" \
            and now - int(prev.get("at") or 0) < interval:
        return prev
    res = fetch_internetdb(ip, now)
    atomic_write(SHODAN_JSON, json.dumps(res).encode())
    return res


def shodan_info():
    c = cfg()
    ip, public = current_wan_ip()
    res = read_shodan()
    stale = False
    if res and (res.get("ip") != ip or (ip and not public and res.get("status") != "skipped")):
        stale = True
    elif res and ip and int(time.time()) - int(res.get("at") or 0) > 2 * SHODAN_INTERVAL:
        stale = True
    return {"enabled": bool(c.get("shodan_enabled")), "wan_ip": ip, "wan_public": public,
            "interval": SHODAN_INTERVAL, "stale": stale, "result": res}



def read_skynet_update():
    try:
        d = json.load(open(SKYNET_UPDATE_JSON))
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def _ver_tuple(v):
    parts = re.findall(r"\d+", str(v or ""))
    if not parts:
        return ()
    return tuple(int(x) for x in (parts + ["0", "0", "0"])[:3])


def _probe_router_skynet_version():
    try:
        p = subprocess.run(ssh_base() + [r"grep -m1 -oE 'v[0-9]{1,2}(\.[0-9]{1,2}){1,2}' /jffs/scripts/firewall 2>/dev/null"],
                           capture_output=True, timeout=12)
        m = re.search(r"v?(\d{1,2}(?:\.\d{1,2}){1,2})", p.stdout.decode("utf-8", "replace"))
        if m:
            return m.group(1)
    except Exception:
        pass
    return ""


def installed_skynet_version():
    """Installed Skynet version: router.json first, then the cached update check, then last probe."""
    try:
        if os.path.exists(ROUTER_JSON):
            v = str((json.load(open(ROUTER_JSON)) or {}).get("skynet_version") or "").strip().lstrip("vV")
            if v:
                return v
    except Exception:
        pass
    try:
        res = read_skynet_update() or {}
        return str(res.get("installed") or "").strip().lstrip("vV")
    except Exception:
        return ""


def fetch_skynet_latest():
    req = urllib.request.Request(SKYNET_UPSTREAM_URL,
        headers={"User-Agent": "ARGUS/1.0 (self-hosted Skynet dashboard)", "Accept": "text/plain"})
    with urllib.request.urlopen(req, timeout=15) as r:
        txt = r.read(65536).decode("utf-8", "replace")
    head = txt[:5000]
    m = re.search(r"-\s*v(\d{1,2}(?:\.\d{1,2}){1,2})\b", head)
    if not m:
        raise ValueError("no version header in upstream firewall.sh")
    dm = re.search(r"#\s*(\d{2}/\d{2}/\d{4})\s*-\s*v", head)
    return m.group(1), (dm.group(1) if dm else "")


def maybe_skynet_update_check(force=False, now=None):
    """Fetch Skynet's upstream firewall.sh header every 6h and compare versions with the installed one."""
    now = int(now or time.time())
    if not cfg().get("update_check"):
        return read_skynet_update()
    prev = read_skynet_update()
    if not force and prev and prev.get("checked_at") and prev.get("installed"):
        retry = 900 if prev.get("ok") is False else SKYNET_UPDATE_INTERVAL
        if now - int(prev.get("checked_at") or 0) < retry:
            return prev
    installed = installed_skynet_version()
    if not installed:
        installed = _probe_router_skynet_version()
    try:
        latest, ldate = fetch_skynet_latest()
        res = {"checked_at": now, "ok": True, "installed": installed, "latest": latest,
               "latest_date": ldate, "error": None,
               "update_available": bool(installed and _ver_tuple(latest) > _ver_tuple(installed))}
    except Exception as e:
        res = dict(prev or {"installed": installed, "latest": "", "latest_date": "", "update_available": False})
        res.update({"checked_at": now, "ok": False, "error": str(e)[:200]})
        if installed and not res.get("installed"):
            res["installed"] = installed
    try:
        atomic_write(SKYNET_UPDATE_JSON, json.dumps(res).encode())
    except Exception:
        pass
    return res


def skynet_update_info():
    c = cfg()
    if not c.get("update_check"):
        return {"enabled": False}
    res = read_skynet_update() or {}
    installed = installed_skynet_version() or res.get("installed") or ""
    latest = res.get("latest") or ""
    return {
        "enabled": True,
        "installed": installed,
        "latest": latest,
        "latest_date": res.get("latest_date") or "",
        "update_available": bool(installed and latest and _ver_tuple(latest) > _ver_tuple(installed)),
        "checked_at": res.get("checked_at"),
        "ok": res.get("ok"),
        "error": res.get("error"),
        "interval": SKYNET_UPDATE_INTERVAL,
        "source": "raw.githubusercontent.com/Adamm00/IPSet_ASUS",
        "url": "https://github.com/Adamm00/IPSet_ASUS",
    }


def read_tailmon_update():
    """Read the cached TAILMON update comparison written by the last check."""
    try:
        d = json.load(open(TAILMON_UPDATE_JSON))
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def _probe_router_tailmon_version():
    """Fallback SSH probe for TAILMON when router.json predates this field."""
    try:
        p = subprocess.run(
            ssh_base() + [r"grep -m1 '^version=' /jffs/scripts/tailmon.sh 2>/dev/null | cut -d= -f2 | tr -d '\"'"],
            capture_output=True, timeout=12)
        m = re.search(r"(\d{1,2}(?:\.\d{1,2}){1,2})", p.stdout.decode("utf-8", "replace"))
        if m:
            return m.group(1)
    except Exception:
        pass
    return ""


def installed_tailmon_version():
    """Installed TAILMON version: router snapshot first, then cached update check."""
    try:
        if os.path.exists(ROUTER_JSON):
            v = str((json.load(open(ROUTER_JSON)) or {}).get("tailmon_version") or "").strip().lstrip("vV")
            if v:
                return v
    except Exception:
        pass
    try:
        res = read_tailmon_update() or {}
        return str(res.get("installed") or "").strip().lstrip("vV")
    except Exception:
        return ""


def fetch_tailmon_latest():
    """Fetch TAILMON's upstream version.txt and return its normalized version."""
    req = urllib.request.Request(TAILMON_UPSTREAM_URL,
        headers={"User-Agent": "ARGUS/1.0 (self-hosted ASUS router dashboard)", "Accept": "text/plain"})
    with urllib.request.urlopen(req, timeout=15) as r:
        txt = r.read(4096).decode("utf-8", "replace")
    m = re.search(r"(\d{1,2}(?:\.\d{1,2}){1,2})", txt)
    if not m:
        raise ValueError("no version in upstream TAILMON version.txt")
    return m.group(1)


def maybe_tailmon_update_check(force=False, now=None):
    """Fetch ViktorJp/TAILMON version.txt every 6h and compare with the router's installed version."""
    now = int(now or time.time())
    if not cfg().get("update_check"):
        return read_tailmon_update()
    prev = read_tailmon_update()
    if not force and prev and prev.get("checked_at") and prev.get("installed"):
        retry = 900 if prev.get("ok") is False else TAILMON_UPDATE_INTERVAL
        if now - int(prev.get("checked_at") or 0) < retry:
            return prev
    installed = installed_tailmon_version()
    if not installed:
        installed = _probe_router_tailmon_version()
    try:
        latest = fetch_tailmon_latest()
        res = {"checked_at": now, "ok": True, "installed": installed, "latest": latest, "error": None,
               "update_available": bool(installed and _ver_tuple(latest) > _ver_tuple(installed))}
    except Exception as e:
        res = dict(prev or {"installed": installed, "latest": "", "update_available": False})
        res.update({"checked_at": now, "ok": False, "error": str(e)[:200]})
        if installed and not res.get("installed"):
            res["installed"] = installed
    try:
        atomic_write(TAILMON_UPDATE_JSON, json.dumps(res).encode())
    except Exception:
        pass
    return res


def tailmon_update_info():
    """Status shape for the Overview/Setup TAILMON version and update indicator."""
    c = cfg()
    if not c.get("update_check"):
        return {"enabled": False}
    res = read_tailmon_update() or {}
    installed = installed_tailmon_version() or res.get("installed") or ""
    latest = res.get("latest") or ""
    return {
        "enabled": True,
        "installed": installed,
        "latest": latest,
        "update_available": bool(installed and latest and _ver_tuple(latest) > _ver_tuple(installed)),
        "checked_at": res.get("checked_at"),
        "ok": res.get("ok"),
        "error": res.get("error"),
        "interval": TAILMON_UPDATE_INTERVAL,
        "source": "raw.githubusercontent.com/ViktorJp/TAILMON",
        "url": ("https://github.com/ViktorJp/TAILMON/releases/tag/v" + latest) if latest else "https://github.com/ViktorJp/TAILMON/releases",
    }


def read_merlin_update():
    """Read the cached Asuswrt-Merlin stable-release comparison."""
    try:
        d = json.load(open(MERLIN_UPDATE_JSON))
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def _fw_tuple(v):
    """Version tuple for firmware builds, including the trailing build suffix."""
    parts = re.findall(r"\d+", str(v or ""))
    if not parts:
        return ()
    return tuple(int(x) for x in (parts + ["0", "0", "0", "0"])[:4])


def installed_merlin_version():
    """Return (model, firmware) from the latest router snapshot."""
    try:
        if os.path.exists(ROUTER_JSON):
            r = json.load(open(ROUTER_JSON)) or {}
            return str(r.get("model") or "").strip(), str(r.get("firmware") or "").strip().lstrip("vV")
    except Exception:
        pass
    return "", ""


def fetch_merlin_latest(model):
    """Parse the latest stable Asuswrt-Merlin build for this router model from the download page."""
    req = urllib.request.Request(MERLIN_UPSTREAM_URL,
        headers={"User-Agent": "ARGUS/1.0 (self-hosted ASUS router dashboard)", "Accept": "text/html"})
    with urllib.request.urlopen(req, timeout=20) as r:
        html = r.read(262144).decode("utf-8", "replace")
    # Only the "Latest release:" block is stable; beta and unsupported blocks are separate.
    m = re.search(r"Latest release:\s*</p>\s*<pre[^>]*>(.*?)</pre>", html, re.S | re.I)
    block = m.group(1) if m else ""
    model_u = model.upper()
    matches = []
    for sha, fname in re.findall(r"([0-9a-f]{64})\s+([A-Za-z0-9._-]+)", block):
        if not fname.upper().startswith(model_u + "_"):
            continue
        rest = fname[len(model) + 1:]
        vm = re.match(r"^(\d{3,4}[._]\d+(?:\.\d+)?(?:_\d+)?)", rest)
        if vm:
            version = re.sub(r"^(\d{3,4})_", r"\1.", vm.group(1))
            matches.append((version, fname))
    if not matches:
        raise ValueError("no stable build for model %s in latest release block" % (model or "?"))
    # If the page lists multiple variants for one model, take the highest stable build.
    return max(matches, key=lambda item: _fw_tuple(item[0]))


def maybe_merlin_update_check(force=False, now=None):
    """Fetch Asuswrt-Merlin's stable download list every 6h and compare with the router firmware."""
    now = int(now or time.time())
    if not cfg().get("update_check"):
        return read_merlin_update()
    prev = read_merlin_update()
    model, installed = installed_merlin_version()
    if (not force and prev and prev.get("checked_at") and prev.get("installed")
            and prev.get("model") == model and prev.get("installed") == installed):
        retry = 900 if prev.get("ok") is False else MERLIN_UPDATE_INTERVAL
        if now - int(prev.get("checked_at") or 0) < retry:
            return prev
    try:
        if not model:
            raise ValueError("router model is not known yet")
        latest, fname = fetch_merlin_latest(model)
        res = {"checked_at": now, "ok": True, "model": model, "installed": installed,
               "latest": latest, "filename": fname, "error": None,
               "update_available": bool(installed and latest and _fw_tuple(latest) > _fw_tuple(installed))}
    except Exception as e:
        base = dict(prev or {})
        if base.get("model") != model:
            base = {"model": model, "installed": installed, "latest": "", "update_available": False}
        base.update({"checked_at": now, "ok": False, "error": str(e)[:200],
                     "model": model, "installed": installed or base.get("installed") or ""})
        latest = base.get("latest") or ""
        base["update_available"] = bool(base.get("installed") and latest and
                                        _fw_tuple(latest) > _fw_tuple(base.get("installed")))
        res = base
    try:
        atomic_write(MERLIN_UPDATE_JSON, json.dumps(res).encode())
    except Exception:
        pass
    return res


def merlin_update_info():
    """Status shape for the Update tab's Asuswrt-Merlin stable firmware row."""
    c = cfg()
    if not c.get("update_check"):
        return {"enabled": False}
    res = read_merlin_update() or {}
    model, installed = installed_merlin_version()
    res_installed = installed or res.get("installed") or ""
    latest = res.get("latest") or ""
    fw = str(res_installed or latest)
    if fw.startswith("3006"):
        url = "https://www.asuswrt-merlin.net/changelog-3006"
    elif fw.startswith("386"):
        url = "https://www.asuswrt-merlin.net/changelog-386"
    elif fw.startswith("380"):
        url = "https://www.asuswrt-merlin.net/changelog-380"
    else:
        url = "https://www.asuswrt-merlin.net/changelog"
    return {
        "enabled": True,
        "model": res.get("model") or model,
        "installed": res_installed,
        "latest": latest,
        "filename": res.get("filename") or "",
        "update_available": bool(res_installed and latest and _fw_tuple(latest) > _fw_tuple(res_installed)),
        "checked_at": res.get("checked_at"),
        "ok": res.get("ok"),
        "error": res.get("error"),
        "interval": MERLIN_UPDATE_INTERVAL,
        "source": "www.asuswrt-merlin.net/download",
        "url": url,
    }


def read_argus_update():
    try:
        d = json.load(open(ARGUS_UPDATE_JSON))
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def fetch_argus_latest():
    req = urllib.request.Request(ARGUS_UPDATE_URL,
        headers={"User-Agent": "ARGUS/" + APP_VERSION, "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        data = json.loads(r.read(65536).decode("utf-8", "replace"))
    tag = str(data.get("tag_name") or "").strip().lstrip("vV")
    if not tag:
        raise ValueError("no release tag_name in GitHub response")
    return tag, str(data.get("html_url") or ""), str(data.get("published_at") or "")


def maybe_argus_update_check(force=False, now=None):
    """Fetch the latest ARGUS release from GitHub every 6h and compare with APP_VERSION."""
    if not ARGUS_UPDATE_CHECK or DEMO:
        return read_argus_update()
    now = int(now or time.time())
    prev = read_argus_update()
    if not force and prev and prev.get("checked_at") and prev.get("current") == APP_VERSION:
        retry = 900 if prev.get("ok") is False else ARGUS_UPDATE_INTERVAL
        if now - int(prev.get("checked_at") or 0) < retry:
            return prev
    try:
        latest, url, published = fetch_argus_latest()
        res = {"checked_at": now, "ok": True, "current": APP_VERSION, "latest": latest,
               "url": url, "latest_date": published, "error": None,
               "update_available": bool(latest and _ver_tuple(latest) > _ver_tuple(APP_VERSION))}
    except Exception as e:
        res = dict(prev or {"current": APP_VERSION, "latest": "", "url": "", "latest_date": "", "update_available": False})
        res.update({"checked_at": now, "ok": False, "error": str(e)[:200], "current": APP_VERSION})
    try:
        atomic_write(ARGUS_UPDATE_JSON, json.dumps(res).encode())
    except Exception:
        pass
    return res


def argus_update_info():
    res = read_argus_update() or {}
    latest = str(res.get("latest") or "").strip().lstrip("vV")
    return {
        "enabled": bool(ARGUS_UPDATE_CHECK),
        "current": APP_VERSION,
        "latest": latest,
        "update_available": bool(latest and _ver_tuple(latest) > _ver_tuple(APP_VERSION)),
        "checked_at": res.get("checked_at"),
        "ok": res.get("ok"),
        "error": res.get("error"),
        "url": res.get("url") or "https://github.com/theorangedynamo/argus/releases",
        "interval": ARGUS_UPDATE_INTERVAL,
        "source": "github.com/theorangedynamo/argus",
    }


def read_crowdsec_update():
    """Read the cached CrowdSec installed-vs-latest comparison."""
    try:
        d = json.load(open(CROWDSEC_UPDATE_JSON))
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def crowdsec_metrics_url(cs_cfg=None):
    """Metrics endpoint for the CrowdSec engine version (explicit url or LAPI host:6060)."""
    cs = cs_cfg if isinstance(cs_cfg, dict) else crowdsec_service.load_config(DATA)
    if cs.get("metrics_url"):
        return cs["metrics_url"]
    url = str(cs.get("url") or "")
    if not url:
        return ""
    try:
        p = urllib.parse.urlsplit(url)
        if not p.hostname:
            return ""
        scheme = p.scheme or "http"
        return "%s://%s:6060/metrics" % (scheme, p.hostname)
    except Exception:
        return ""


def fetch_crowdsec_installed(metrics_url):
    """Read cs_info{version=...} from the CrowdSec Prometheus metrics endpoint."""
    if not metrics_url:
        raise ValueError("CrowdSec metrics URL is not configured")
    req = urllib.request.Request(metrics_url, headers={
        "User-Agent": "ARGUS/" + APP_VERSION, "Accept": "text/plain"})
    with urllib.request.urlopen(req, timeout=10) as r:
        txt = r.read(262144).decode("utf-8", "replace")
    ver = crowdsec_service.parse_metrics_version(txt)
    if not ver:
        raise ValueError("cs_info version not found in CrowdSec metrics — is the metrics port published?")
    return ver


def fetch_crowdsec_latest():
    """Fetch the latest CrowdSec engine release tag from GitHub."""
    req = urllib.request.Request(CROWDSEC_UPDATE_URL, headers={
        "User-Agent": "ARGUS/" + APP_VERSION, "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        data = json.loads(r.read(65536).decode("utf-8", "replace"))
    tag = crowdsec_service.normalize_version(data.get("tag_name"))
    if not tag:
        raise ValueError("no release tag_name in GitHub response")
    return tag, str(data.get("html_url") or ""), str(data.get("published_at") or "")


def maybe_crowdsec_update_check(force=False, now=None):
    """Compare the running CrowdSec container version with the latest GitHub release (6h cache)."""
    if not cfg().get("update_check") or DEMO:
        return read_crowdsec_update()
    cs = crowdsec_service.load_config(DATA)
    if not (cs.get("enabled") and cs.get("url")):
        return read_crowdsec_update()
    now = int(now or time.time())
    murl = crowdsec_metrics_url(cs)
    prev = read_crowdsec_update()
    if (not force and prev and prev.get("checked_at") and prev.get("metrics_url") == murl
            and prev.get("installed")):
        retry = 900 if prev.get("ok") is False else CROWDSEC_UPDATE_INTERVAL
        if now - int(prev.get("checked_at") or 0) < retry:
            return prev
    try:
        installed = fetch_crowdsec_installed(murl)
        latest, url, published = fetch_crowdsec_latest()
        res = {"checked_at": now, "ok": True, "installed": installed, "latest": latest,
               "url": url, "latest_date": published, "metrics_url": murl, "error": None,
               "update_available": bool(installed and latest and _ver_tuple(latest) > _ver_tuple(installed))}
    except Exception as e:
        res = dict(prev or {"installed": "", "latest": "", "update_available": False, "metrics_url": murl})
        res.update({"checked_at": now, "ok": False, "error": str(e)[:200], "metrics_url": murl})
    try:
        atomic_write(CROWDSEC_UPDATE_JSON, json.dumps(res).encode())
    except Exception:
        pass
    return res


def crowdsec_update_info():
    """Status shape for the Update tab's CrowdSec row (only when CrowdSec is enabled)."""
    cs = crowdsec_service.load_config(DATA)
    if not (cfg().get("update_check") and cs.get("enabled") and cs.get("url")):
        return {"enabled": False, "id": "crowdsec", "name": "CrowdSec"}
    res = read_crowdsec_update() or {}
    installed = str(res.get("installed") or "")
    latest = str(res.get("latest") or "")
    url = res.get("url") or ("https://github.com/crowdsecurity/crowdsec/releases/tag/v" + latest
                             if latest else "https://github.com/crowdsecurity/crowdsec/releases")
    return {
        "enabled": True, "id": "crowdsec", "name": "CrowdSec",
        "installed": installed, "latest": latest,
        "update_available": bool(installed and latest and _ver_tuple(latest) > _ver_tuple(installed)),
        "checked_at": res.get("checked_at"), "ok": res.get("ok"), "error": res.get("error"),
        "interval": CROWDSEC_UPDATE_INTERVAL,
        "source": "github.com/crowdsecurity/crowdsec",
        "url": url, "metrics_url": res.get("metrics_url") or crowdsec_metrics_url(cs),
    }


# ---------------------------------------------------------------- router extras (AiProtection, syslog, clients, DPI apps)
AI_DB = "/jffs/.sys/AiProtectionMonitor/AiProtectionMonitor.db"
TRAFFIC_DB = "/jffs/.sys/TrafficAnalyzer/TrafficAnalyzer.db"
AW_KEYS = ["wrs_protect_enable", "wrs_mals_enable", "wrs_cc_enable", "wrs_vp_enable", "wrs_enable",
           "wrs_app_enable", "wrs_rulelist", "wrs_app_rulelist", "bwdpi_wh_enable", "bwdpi_sig_ver",
           "bwdpi_dpi_ver", "wrs_cc_t", "wrs_mals_t", "wrs_vp_t", "TM_EULA", "wrs_mail_bit"]
AI_TYPES = {1: "Botnet / C&C", 2: "Malicious site", 3: "Vulnerability (IPS)"}
_MONTHS = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
           "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}
MAC_RE = re.compile(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$")


def read_extras():
    try:
        d = json.load(open(EXTRAS_JSON))
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _router_sql(db, sql):
    cmd = "sqlite3 -readonly -separator '\t' '%s' \"%s\" 2>/dev/null" % (db, sql.replace('"', '\\"'))
    return ssh_bytes(cmd, timeout=35).decode("utf-8", "replace")


def _mac_name_map():
    """Map MAC address -> hostname/device name from devices.txt.

    devices.txt contains three useful shapes: manual custom names
    (name>MAC), DHCP lease lines (lease mac ip host ...), and the router's
    JS device list ({ip:'...',mac:'...',name:'...'}).  AiProtection events
    carry only the MAC, so read all three instead of showing a bare address.
    """
    out = {}
    try:
        txt = open(DEV_PATH, errors="replace").read()
    except Exception:
        return out
    try:
        _, _, custom = txt.partition("@@CUSTOM@@")
        for entry in custom.partition("@@SETTINGS@@")[0].strip().split("<"):
            bits = entry.split(">")
            if len(bits) >= 2 and bits[0].strip() and bits[1].strip():
                m = bits[1].strip().upper()
                if MAC_RE.match(m):
                    out[m] = bits[0].strip()
    except Exception:
        pass
    try:
        leases, _, _ = txt.partition("@@CUSTOM@@")
        for line in leases.splitlines():
            parts = line.split()
            if len(parts) >= 4 and MAC_RE.match(parts[1].strip().upper()):
                host = parts[3].strip()
                if host and host != "*":
                    out.setdefault(parts[1].strip().upper(), host)
    except Exception:
        pass
    try:
        for m in re.finditer(r"\{ip:'[^']*',mac:'([^']+)',name:'([^']*)'", txt):
            mac = m.group(1).strip().upper()
            name = m.group(2).strip()
            if MAC_RE.match(mac) and name and name not in ("*", "Unknown"):
                out.setdefault(mac, name)
    except Exception:
        pass
    return out


def sync_router_extras():
    cmd = ("for k in %s; do printf '%%s\\t%%s\\n' \"$k\" \"$(nvram get $k 2>/dev/null)\"; done; "
           "echo '@@RULE@@'; head -2 /tmp/bwdpi/rule.version 2>/dev/null; "
           "echo '@@FW@@'; nvram get buildno; nvram get extendno" % " ".join(AW_KEYS))
    txt = ssh_bytes(cmd, timeout=25).decode("utf-8", "replace")
    nv, _, rest = txt.partition("@@RULE@@")
    rule, _, fw = rest.partition("@@FW@@")
    nvram = {}
    for line in nv.splitlines():
        if "\t" in line:
            k, v = line.split("\t", 1)
            nvram[k.strip()] = v.strip()
    rv, rt = "", None
    for ln in rule.splitlines():
        if ln.startswith("Version:"):
            rv = ln.split(":", 1)[1].strip()
        elif ln.startswith("Time:"):
            try:
                rt = int(ln.split(":", 1)[1].strip())
            except Exception:
                rt = None
    out = {"at": int(time.time()), "nvram": nvram, "rule_version": rv, "rule_time": rt}
    atomic_write(EXTRAS_JSON, json.dumps(out).encode())
    return out


def sync_aiprotection():
    sql = ("SELECT coalesce(timestamp,0),coalesce(type,0),coalesce(mac,''),coalesce(src,''),coalesce(dst,''),"
           "coalesce(id,''),coalesce(dir,''),coalesce(cat_id,''),coalesce(severity,'') FROM monitor ORDER BY timestamp")
    txt = _router_sql(AI_DB, sql)
    rows = []
    for line in txt.splitlines():
        p = line.split("\t")
        if len(p) < 9:
            p += [""] * (9 - len(p))
        try:
            ts = int(float(p[0] or 0)); typ = int(float(p[1] or 0))
        except Exception:
            continue
        if not ts:
            continue
        rows.append((ts, typ, p[2].strip().upper(), p[3].strip(), p[4].strip(), p[7].strip(),
                     p[8].strip(), p[6].strip(), p[5].strip()))
    if _store is not None:
        return _store.upsert_aiprot_events(rows[-20000:], int(time.time()))
    return 0


def sync_apps():
    last = int(_store.get_meta("apps_last_hour", 0)) if _store else 0
    t0 = max(0, last - 7200) if last else 0
    sql = ("SELECT coalesce(mac,''),coalesce(app_name,''),coalesce(cat_name,''),(timestamp/3600)*3600 AS h,"
           "sum(tx),sum(rx) FROM traffic WHERE timestamp >= %d GROUP BY 1,2,3,4" % t0)
    txt = _router_sql(TRAFFIC_DB, sql)
    rows = []
    maxh = last
    for line in txt.splitlines():
        p = line.split("\t")
        if len(p) < 6:
            continue
        try:
            h = int(float(p[3] or 0)); tx = int(float(p[4] or 0)); rx = int(float(p[5] or 0))
        except Exception:
            continue
        if not h:
            continue
        rows.append((p[0].strip().upper(), p[1].strip() or "Unknown", p[2].strip() or "Uncategorized", h, tx, rx))
        if h > maxh:
            maxh = h
    if _store is not None:
        _store.upsert_app_traffic(rows)
        if maxh > last:
            _store.set_meta("apps_last_hour", maxh)
        _store.con.commit()
    return len(rows)


def sync_clients():
    cmd = ("cat /tmp/clientlist.json 2>/dev/null; echo '@@ALLW@@'; cat /tmp/allwclientlist.json 2>/dev/null; "
           "echo '@@LEASES@@'; cat /var/lib/misc/dnsmasq.leases 2>/dev/null; echo '@@CUSTOM@@'; nvram get custom_clientlist 2>/dev/null")
    txt = ssh_bytes(cmd, timeout=25).decode("utf-8", "replace")
    cl, _, rest = txt.partition("@@ALLW@@")
    aw, _, rest = rest.partition("@@LEASES@@")
    leases_txt, _, custom = rest.partition("@@CUSTOM@@")
    wireless = {}

    def walk(obj):
        for ap, bands in (obj or {}).items():
            if not isinstance(bands, dict):
                continue
            for band, clients in bands.items():
                if not isinstance(clients, dict):
                    continue
                for mac, info in clients.items():
                    m = str(mac).upper()
                    if not MAC_RE.match(m) or not isinstance(info, dict):
                        continue
                    r = wireless.setdefault(m, {})
                    r["ap"] = ap; r["band"] = band
                    r["ip"] = r.get("ip") or (info.get("ip") or "")
                    r["rssi"] = r.get("rssi") if r.get("rssi") is not None else info.get("rssi")
                    r["ifname"] = r.get("ifname") or info.get("ifname") or ""
                    r["auth"] = r.get("auth") or info.get("wifi_auth") or ""
    try:
        walk(json.loads(cl))
    except Exception:
        pass
    try:
        walk(json.loads(aw))
    except Exception:
        pass
    custom_names = {}
    for entry in (custom or "").strip().split("<"):
        bits = entry.split(">")
        if len(bits) >= 2 and bits[0].strip() and bits[1].strip():
            custom_names[bits[1].strip().upper()] = bits[0].strip()
    leases = {}
    for line in leases_txt.splitlines():
        p = line.split()
        if len(p) >= 4:
            m = p[1].upper(); ip = p[2]; host = p[3] if p[3] != "*" else ""
            leases[m] = {"ip": ip, "hostname": host}
    names_ip = load_device_names()
    out = []
    for m, r in wireless.items():
        ip = r.get("ip") or leases.get(m, {}).get("ip", "")
        name = custom_names.get(m) or (leases.get(m, {}).get("hostname") or "") or names_ip.get(ip, "") or ""
        out.append({"mac": m, "name": name or None, "ip": ip or None, "hostname": leases.get(m, {}).get("hostname") or None,
                    "conn": "wifi", "ifname": " · ".join(x for x in (r.get("ifname"), r.get("band")) if x) or None,
                    "ap": r.get("ap"), "rssi": r.get("rssi"),
                    "auth": r.get("auth") or None, "online": 1})
    for m, l in leases.items():
        if m in wireless:
            continue
        out.append({"mac": m, "name": custom_names.get(m) or l.get("hostname") or names_ip.get(l.get("ip"), "") or None,
                    "ip": l.get("ip"), "hostname": l.get("hostname") or None, "conn": "wired", "ifname": None,
                    "ap": None, "rssi": None, "auth": None, "online": 0})
    if _store is None:
        return 0
    now = int(time.time())
    seeded = _store.get_meta("clients_seeded") == "1"
    new = _store.update_router_clients(out, now, seed=not seeded)
    if not seeded:
        _store.set_meta("clients_seeded", "1")
        _store.set_meta("clients_seeded_at", now)
        _store.con.commit()
    return len(new)


def _syslog_category(msg):
    low = msg.lower()
    sev = "info"
    if any(x in low for x in ("fail", "error", "denied", "invalid", "segfault", "out of memory", "timeout", "refused")):
        sev = "error"
    elif any(x in low for x in ("warn", "drop", "reject", "reset", "stale", "retry")):
        sev = "warn"
    if any(x in low for x in ("sshd", "dropbear", "login", "password", "httpd_login", "auth")):
        cat = "auth"
    elif any(x in low for x in ("wrs", "aiprotection", "bwdpi", "trend micro", "wred", "dcd ")):
        cat = "aiprotection"
    elif "skynet" in low:
        cat = "skynet"
    elif any(x in low for x in ("dhcp", "udhcpc", "dnsmasq", "ntp", "wan", "ppp", "eth0", "link up", "link down", "lte")):
        cat = "network"
    elif any(x in low for x in ("rc_service", "restart", "upgrade", "reboot", "crond", "service-event", "syslogd")):
        cat = "system"
    else:
        cat = "other"
    return cat, sev


def sync_syslog():
    cmd = ("tail -n 400 /jffs/syslog.log 2>/dev/null; echo '@@ROT@@'; tail -n 200 /jffs/syslog.log-1 2>/dev/null")
    txt = ssh_bytes(cmd, timeout=25).decode("utf-8", "replace")
    rows = []
    seen = set()
    nowlt = time.localtime()
    for raw in txt.splitlines():
        line = raw.strip()
        if not line or line == "@@ROT@@":
            continue
        m = re.match(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(.*)$", line)
        if not m:
            continue
        mon = _MONTHS.get(m.group(1))
        if not mon:
            continue
        msg = m.group(6).strip()
        low = msg.lower()
        if msg.startswith("bsd:") and not any(x in low for x in ("fail", "error", "reject", "denied")):
            continue
        year = nowlt.tm_year - (1 if mon > nowlt.tm_mon + 1 else 0)
        try:
            ts = int(time.mktime((year, mon, int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)), 0, 0, -1)))
        except Exception:
            continue
        if line in seen:
            continue
        seen.add(line)
        cat, sev = _syslog_category(msg)
        rows.append((ts, cat, sev, msg[:600]))
    if _store is not None:
        return _store.ingest_router_events(rows, int(time.time()))
    return 0


def collect_router_extras(status=None):
    if _store is None:
        return
    now = int(time.time())
    jobs = [("extras", 300, sync_router_extras), ("aiprot", 300, sync_aiprotection),
            ("clients", 60, sync_clients), ("syslog", 60, sync_syslog), ("apps", 1800, sync_apps),
            ("tailscale", 60, sync_tailscale), ("tailnet_traffic", TAILNET_TRAFFIC_INTERVAL, sync_tailnet_traffic)]
    for key, every, fn in jobs:
        try:
            if now - int(_store.get_meta(key + "_synced_at", 0)) < every:
                continue
            fn()
            _store.set_meta(key + "_synced_at", now)
            _store.con.commit()
            _store.set_meta(key + "_error", "")
        except Exception as e:
            log_exc("router extras " + key, e)
            try:
                _store.set_meta(key + "_error", str(e)[:180])
                _store.con.commit()
            except Exception:
                pass
            if status is not None:
                status[key + "_error"] = str(e)[:160]




# ---------------------------------------------------------------- Tailscale / tailnet
_TS_LOCK = threading.Lock()
_TS_CACHE = {"mtime": None, "data": {}}


def _ts_iso(v):
    if not v or not isinstance(v, str):
        return None
    try:
        ts = int(datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp())
        return ts if ts > 0 else None
    except Exception:
        return None


def _ts_clean_device(p, is_self=False):
    if not isinstance(p, dict):
        return None
    ips = p.get("ips") if isinstance(p.get("ips"), list) else p.get("TailscaleIPs") or []
    ips = [str(x) for x in ips if x]
    raw_last = p.get("last_seen")
    last_seen = raw_last if isinstance(raw_last, int) and raw_last > 0 else _ts_iso(p.get("LastSeen"))
    raw_created = p.get("created")
    created = raw_created if isinstance(raw_created, int) and raw_created > 0 else _ts_iso(p.get("Created"))
    routes = p.get("routes") if isinstance(p.get("routes"), list) else (p.get("PrimaryRoutes") or [])
    tags = p.get("tags") if isinstance(p.get("tags"), list) else (p.get("Tags") or [])
    online = p.get("online") if "online" in p else p.get("Online")
    exit_node = p.get("exit_node") if "exit_node" in p else p.get("ExitNode")
    exit_opt = p.get("exit_node_option") if "exit_node_option" in p else p.get("ExitNodeOption")
    return {
        "hostname": p.get("hostname") or p.get("HostName") or "",
        "dns_name": (p.get("dns_name") or p.get("DNSName") or "").rstrip("."),
        "ips": ips,
        "ip": next((x for x in ips if ":" not in x), ips[0] if ips else ""),
        "os": p.get("os") or p.get("OS") or "",
        "online": bool(online),
        "last_seen": last_seen,
        "created": created,
        "tags": tags,
        "routes": routes,
        "exit_node": bool(exit_node),
        "exit_node_option": bool(exit_opt),
        "relay": p.get("relay") or p.get("Relay") or "",
        "rx_bytes": int(p.get("rx_bytes") or p.get("RxBytes") or 0) if isinstance(p.get("rx_bytes") if "rx_bytes" in p else p.get("RxBytes"), (int, float)) else 0,
        "tx_bytes": int(p.get("tx_bytes") or p.get("TxBytes") or 0) if isinstance(p.get("tx_bytes") if "tx_bytes" in p else p.get("TxBytes"), (int, float)) else 0,
    }


def _tailscale_sanitize(raw):
    if not isinstance(raw, dict):
        raise ValueError("bad Tailscale status JSON")
    if isinstance(raw.get("peers"), list) and isinstance(raw.get("tailnet"), dict):
        tail = raw.get("tailnet") or {}
        return {
            "backend_state": raw.get("backend_state"), "version": raw.get("version"),
            "tailnet": {"suffix": tail.get("suffix") or "", "magic_dns": bool(tail.get("magic_dns"))},
            "self": _ts_clean_device(raw.get("self") or {}, True),
            "peers": [x for x in (_ts_clean_device(q) for q in raw.get("peers") or []) if x],
            "health": raw.get("health") or [],
        }
    tail_obj = raw.get("CurrentTailnet") or {}
    return {
        "backend_state": raw.get("BackendState"),
        "version": raw.get("Version"),
        "tailnet": {"suffix": tail_obj.get("MagicDNSSuffix") or raw.get("MagicDNSSuffix") or "",
                    "magic_dns": bool(tail_obj.get("MagicDNSEnabled"))},
        "self": _ts_clean_device(raw.get("Self") or {}, True),
        "peers": [x for x in (_ts_clean_device(p) for p in (raw.get("Peer") or {}).values()) if x],
        "health": raw.get("Health") or [],
    }


def _tailscale_localapi(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(3.0)
    try:
        s.connect(path)
        s.sendall(b"GET /localapi/v0/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        buf = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
            if len(buf) > 8 * 1024 * 1024:
                break
    finally:
        s.close()
    head, _, body = buf.partition(b"\r\n\r\n")
    if b" 200 " not in head.split(b"\r\n", 1)[0]:
        raise RuntimeError("Tailscale LocalAPI returned " + head.split(b"\r\n", 1)[0].decode("utf-8", "replace")[:80])
    return json.loads(body.decode("utf-8"))


def sync_tailscale():
    """Read Tailscale status from the LocalAPI socket or a snapshot file; store a sanitized summary."""
    raw = None
    source = None
    err = None
    if os.path.exists(TAILSCALE_SOCKET):
        try:
            raw = _tailscale_localapi(TAILSCALE_SOCKET)
            source = "socket"
        except Exception as e:
            err = str(e)[:180]
    if raw is None and os.path.isfile(TAILSCALE_STATUS_FILE):
        try:
            raw = json.load(open(TAILSCALE_STATUS_FILE))
            source = "snapshot"
            err = None
        except Exception as e:
            err = str(e)[:180]
    if raw is None:
        norm = {"available": False,
                "error": err or "no Tailscale status source configured (set TAILSCALE_STATUS_FILE or mount TAILSCALE_SOCKET)",
                "source": None, "collected_at": int(time.time()), "backend_state": None, "version": None,
                "tailnet": {}, "self": None, "peers": [], "health": []}
    else:
        try:
            norm = _tailscale_sanitize(raw)
            norm.update(available=True, source=source, collected_at=int(time.time()))
        except Exception as e:
            norm = {"available": False, "error": str(e)[:180], "source": source, "collected_at": int(time.time()),
                    "backend_state": None, "version": None, "tailnet": {}, "self": None, "peers": [], "health": []}
    atomic_write(TAILSCALE_JSON, (json.dumps(norm, indent=1) + "\n").encode())
    with _TS_LOCK:
        _TS_CACHE["mtime"] = None
        _TS_CACHE["data"] = {}
    return norm




def tailnet_router_status():
    try:
        return json.load(open(TAILNET_ROUTER_JSON))
    except Exception:
        return {}


def apply_tailnet_sample(norm, now, source):
    """Store one sanitized Tailscale status sample: compute peer deltas, update DB rollups and tailnet_router.json."""
    prev_data = tailnet_router_status()
    prev = {}
    if prev_data.get("available"):
        for x in prev_data.get("peers") or []:
            if x.get("key"):
                prev[x["key"]] = x
    prev_at = int(prev_data.get("collected_at") or 0)
    dt = now - prev_at if prev_at and 0 < now - prev_at <= 3600 else 0
    peers = list(norm.get("peers") or [])
    if norm.get("self"):
        # include the router's own counters only when they are non-zero (normally 0 in userspace mode)
        s = dict(norm["self"])
        if int(s.get("rx_bytes") or 0) or int(s.get("tx_bytes") or 0):
            peers.append(s)
    rows = []
    hour = (now // 3600) * 3600
    for p in peers:
        key = p.get("dns_name") or p.get("ip") or p.get("hostname") or ""
        if not key:
            continue
        rx = int(p.get("rx_bytes") or 0)
        tx = int(p.get("tx_bytes") or 0)
        old = prev.get(key)
        if old is None:
            drx = dtx = 0  # first sample: baseline only
        else:
            orx = int(old.get("rx_bytes") or 0)
            otx = int(old.get("tx_bytes") or 0)
            drx = rx - orx if rx >= orx else rx
            dtx = tx - otx if tx >= otx else tx
        drx = max(0, drx)
        dtx = max(0, dtx)
        p = dict(p)
        p["key"] = key
        p["rx_delta"] = drx
        p["tx_delta"] = dtx
        rows.append(p)
        if _store is not None and (drx or dtx):
            try:
                _store.con.execute(
                    "INSERT INTO tailnet_hours(hour,key,hostname,rx,tx) VALUES(?,?,?,?,?) "
                    "ON CONFLICT(hour,key) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx, hostname=excluded.hostname",
                    (hour, key, p.get("hostname") or "", drx, dtx))
            except Exception:
                pass
    if _store is not None:
        for p in rows:
            try:
                _store.con.execute(
                    "INSERT OR REPLACE INTO tailnet_traffic(ts,key,hostname,rx_delta,tx_delta,online) VALUES(?,?,?,?,?,?)",
                    (now, p["key"], p.get("hostname") or "", p.get("rx_delta", 0), p.get("tx_delta", 0), 1 if p.get("online") else 0))
            except Exception:
                pass
    if _store is not None:
        try:
            _store.con.commit()
        except Exception:
            pass
    norm.update(available=True, source=source, collected_at=now, sample_dt=dt, peers=rows,
                router_host=cfg().get("router_host") or "")
    atomic_write(TAILNET_ROUTER_JSON, (json.dumps(norm, indent=1) + "\n").encode())
    return norm


def sync_tailnet_traffic():
    """Sample the router's Tailscale peer counters over SSH in pull mode; push mode feeds it via /api/push/tailnet."""
    now = int(time.time())
    if cfg().get("connection_mode", "pull") != "pull":
        # Do not overwrite router-push samples with an SSH error.
        cur = tailnet_router_status()
        if cur:
            return cur
        return {"available": False, "error": "router-side tailnet traffic stats need SSH pull or the push agent tailnet feed",
                "source": None, "collected_at": now, "peers": [], "self": None, "version": None, "sample_dt": 0}
    try:
        raw = ssh_bytes("(/opt/bin/tailscale status --json 2>/dev/null || tailscale status --json)", timeout=25)
        data = json.loads(raw.decode("utf-8", "replace"))
        norm = _tailscale_sanitize(data)
    except Exception as e:
        log_exc("tailnet traffic", e)
        norm = {"available": False, "error": str(e)[:180], "source": "router-ssh", "collected_at": now,
                "peers": [], "self": None, "version": None, "sample_dt": 0}
        atomic_write(TAILNET_ROUTER_JSON, (json.dumps(norm, indent=1) + "\n").encode())
        return norm
    return apply_tailnet_sample(norm, now, "router-ssh")


def process_push_tailnet():
    """Collector-side: apply tailscale status samples queued by POST /api/push/tailnet (runs in the collector thread)."""
    res = {"samples": 0}
    if _store is None or not os.path.isdir(PUSH_INBOX):
        return res
    try:
        files = sorted(f for f in os.listdir(PUSH_INBOX) if f.endswith(".tailnet"))
    except Exception:
        return res
    for fn in files:
        path = os.path.join(PUSH_INBOX, fn)
        try:
            raw = json.loads(open(path, "rb").read().decode("utf-8", "replace"))
        except Exception:
            raw = None
        try:
            os.remove(path)
        except Exception:
            pass
        if raw is None:
            continue
        try:
            norm = _tailscale_sanitize(raw)
            apply_tailnet_sample(norm, int(time.time()), "router-push")
            res["samples"] += 1
        except Exception:
            pass
    return res


def _tailnet_traffic_series(con, from_ts, to_ts):
    span = max(1, to_ts - from_ts)
    bucket = 3600 if span <= 7 * DAY else DAY
    start = (from_ts // bucket) * bucket
    nb = max(1, (to_ts - start + bucket - 1) // bucket)
    series = [{"t": start + i * bucket, "rx": 0, "tx": 0} for i in range(nb)]
    try:
        if bucket == 3600:
            rows = con.execute(
                "SELECT hour, sum(rx), sum(tx) FROM tailnet_hours WHERE hour >= ? AND hour < ? GROUP BY hour",
                (start, to_ts)).fetchall()
        else:
            rows = con.execute(
                "SELECT (hour / 86400) * 86400 AS d, sum(rx), sum(tx) FROM tailnet_hours WHERE hour >= ? AND hour < ? GROUP BY d",
                (start, to_ts)).fetchall()
        for t, rx, tx in rows:
            i = int((int(t) - start) // bucket)
            if 0 <= i < nb:
                series[i]["rx"] += int(rx or 0)
                series[i]["tx"] += int(tx or 0)
    except Exception:
        pass
    return series, bucket


def tailnet_status():
    try:
        st = os.stat(TAILSCALE_JSON)
    except Exception:
        return {}
    with _TS_LOCK:
        if _TS_CACHE.get("mtime") == st.st_mtime_ns:
            return _TS_CACHE.get("data") or {}
    try:
        data = json.load(open(TAILSCALE_JSON))
    except Exception:
        return {}
    with _TS_LOCK:
        _TS_CACHE["mtime"] = st.st_mtime_ns
        _TS_CACHE["data"] = data
    return data


def tailnet_presence():
    """Primary Tailnet presence: router's own Tailscale status (SSH); fall back to snapshot/socket file."""
    rt = tailnet_router_status()
    if rt and rt.get("available") and rt.get("self"):
        peers = []
        for p in rt.get("peers") or []:
            q = {k: v for k, v in p.items() if k not in ("rx_delta", "tx_delta", "key")}
            peers.append(q)
        return {"available": True, "source": rt.get("source") or "router-ssh", "collected_at": rt.get("collected_at"),
                "backend_state": rt.get("backend_state"), "version": rt.get("version"),
                "tailnet": rt.get("tailnet") or {}, "self": rt.get("self") or {},
                "peers": peers, "health": rt.get("health") or []}
    return tailnet_status()


def _tailnet_all(data):
    out = []
    if isinstance(data, dict) and data.get("self"):
        out.append(dict(data["self"], self=True))
    if isinstance(data, dict):
        for p in data.get("peers") or []:
            out.append(dict(p, self=False))
    return out


def tailnet_guard_info():
    return {"enabled": TAILNET_ONLY, "allow": [str(n) for n in TAILNET_ALLOW_NETS],
            "trusted_proxies": [str(n) for n in TRUSTED_PROXY_NETS],
            "socket": TAILSCALE_SOCKET, "status_file": TAILSCALE_STATUS_FILE}


def build_tailnet(con=None, from_ts=None, to_ts=None):
    data = tailnet_presence()
    now = int(time.time())
    rt = tailnet_router_status()
    rt_ok = bool(rt.get("available"))
    rt_map = {}
    if rt_ok:
        for p in rt.get("peers") or []:
            k = p.get("key") or p.get("dns_name") or p.get("ip") or ""
            if k:
                rt_map[k] = p
            for ip in p.get("ips") or []:
                rt_map["ip:" + str(ip)] = p
    rt_dt = max(1, int(rt.get("sample_dt") or TAILNET_TRAFFIC_INTERVAL))
    if rt_ok:
        rpeers = rt.get("peers") or []
        total_rx = sum(int(p.get("rx_bytes") or 0) for p in rpeers)
        total_tx = sum(int(p.get("tx_bytes") or 0) for p in rpeers)
        rate_rx = sum(int(p.get("rx_delta") or 0) for p in rpeers) / rt_dt
        rate_tx = sum(int(p.get("tx_delta") or 0) for p in rpeers) / rt_dt
        traffic = {"available": True, "source": rt.get("source") or "router-ssh", "collected_at": rt.get("collected_at"),
                   "router_host": rt.get("router_host") or "", "total_rx": total_rx, "total_tx": total_tx,
                   "rate_rx": rate_rx, "rate_tx": rate_tx,
                   "online_peers": sum(1 for p in rpeers if p.get("online")),
                   "active_peers": sum(1 for p in rpeers if p.get("online") and (int(p.get("rx_delta") or 0) or int(p.get("tx_delta") or 0))),
                   "peers": len(rpeers)}
    else:
        traffic = {"available": False, "error": rt.get("error") or "router-side tailnet traffic stats have not been collected yet (SSH pull or the router push agent)",
                   "source": rt.get("source") or None, "collected_at": rt.get("collected_at"), "router_host": cfg().get("router_host") or "",
                   "total_rx": 0, "total_tx": 0, "rate_rx": 0, "rate_tx": 0, "online_peers": 0, "active_peers": 0, "peers": 0}
    series, bucket = [], 3600
    if con is not None and from_ts is not None and to_ts is not None:
        series, bucket = _tailnet_traffic_series(con, int(from_ts), int(to_ts))
    if from_ts is None:
        from_ts = now - DAY
    if to_ts is None:
        to_ts = now
    if not data or not data.get("available"):
        return {"available": False,
                "error": (data or {}).get("error") or "Tailscale status has not been collected yet",
                "source": (data or {}).get("source"), "collected_at": (data or {}).get("collected_at"),
                "tailnet": {}, "self": None, "devices": [], "health": [],
                "counts": {"total": 0, "online": 0, "offline": 0}, "guard": tailnet_guard_info(),
                "traffic": traffic, "traffic_series": series, "traffic_bucket": bucket,
                "from": int(from_ts), "to": int(to_ts)}
    devices = _tailnet_all(data)
    for d in devices:
        key = d.get("dns_name") or d.get("ip") or d.get("hostname") or ""
        rp = rt_map.get(key) or rt_map.get("ip:" + str(d.get("ip") or ""))
        if rp:
            d["router_rx_bytes"] = int(rp.get("rx_bytes") or 0)
            d["router_tx_bytes"] = int(rp.get("tx_bytes") or 0)
            d["router_rate_rx"] = max(0, int(rp.get("rx_delta") or 0)) / rt_dt
            d["router_rate_tx"] = max(0, int(rp.get("tx_delta") or 0)) / rt_dt
            d["router_online"] = bool(rp.get("online"))
        else:
            d["router_rx_bytes"] = None
            d["router_tx_bytes"] = None
    online = sum(1 for d in devices if d.get("online"))
    devices.sort(key=lambda x: (0 if x.get("self") else 1, 0 if x.get("online") else 1, (x.get("hostname") or "").lower()))
    return {"available": True, "source": data.get("source"), "collected_at": data.get("collected_at"),
            "backend_state": data.get("backend_state"), "version": data.get("version"),
            "tailnet": data.get("tailnet") or {}, "self": data.get("self") or {},
            "devices": devices, "health": data.get("health") or [],
            "counts": {"total": len(devices), "online": online, "offline": len(devices) - online},
            "guard": tailnet_guard_info(), "traffic": traffic, "traffic_series": series,
            "traffic_bucket": bucket, "from": int(from_ts), "to": int(to_ts)}


def tailnet_summary():
    data = tailnet_presence()
    if not data:
        return {"available": False, "error": "Tailscale status has not been collected yet", "source": None,
                "collected_at": None, "suffix": "", "self_hostname": "", "self_ip": "", "total": 0, "online": 0,
                "guard": tailnet_guard_info()}
    devices = _tailnet_all(data)
    selfd = data.get("self") or {}
    return {"available": bool(data.get("available")), "error": data.get("error"), "source": data.get("source"),
            "collected_at": data.get("collected_at"), "suffix": (data.get("tailnet") or {}).get("suffix") or "",
            "self_hostname": selfd.get("hostname") or "", "self_ip": selfd.get("ip") or "",
            "total": len(devices), "online": sum(1 for d in devices if d.get("online")),
            "backend_state": data.get("backend_state"), "version": data.get("version"),
            "guard": tailnet_guard_info()}


def tailnet_devices_map():
    data = tailnet_presence()
    out = {}
    if not data or not data.get("available"):
        return out
    for d in _tailnet_all(data):
        for ip in d.get("ips") or []:
            out[ip] = d
    return out


def tailnet_for_ip(ip):
    d = tailnet_devices_map().get(ip)
    if not d:
        return None
    return {k: d.get(k) for k in ("hostname", "dns_name", "ips", "ip", "os", "online", "last_seen", "tags", "routes", "exit_node", "relay")}


def is_tailnet_ip(ip):
    return _ip_in_nets(ip, TAILNET_NETS)


def tailnet_search(q):
    data = tailnet_presence()
    if not data or not data.get("available"):
        return []
    ql = (q or "").strip().lower()
    if not ql:
        return []
    out = []
    for d in _tailnet_all(data):
        hay = " ".join([str(d.get("hostname") or ""), str(d.get("dns_name") or ""), str(d.get("os") or "")]
                       + [str(x) for x in (d.get("ips") or [])] + [str(t) for t in (d.get("tags") or [])]).lower()
        if ql in hay:
            out.append({k: d.get(k) for k in ("hostname", "dns_name", "ips", "ip", "os", "online", "last_seen", "tags", "routes", "exit_node")})
    return out[:20]


def protection_posture():
    ex = read_extras()
    nv = ex.get("nvram") or {}
    flags = []
    for label, key in (("Network Protection", "wrs_protect_enable"), ("Malicious Sites Blocking", "wrs_mals_enable"),
                       ("Botnet / C&C Blocking", "wrs_cc_enable"), ("Vulnerability Protection (IPS)", "wrs_vp_enable"),
                       ("Parental Controls", "wrs_enable"), ("Web & Apps Filter", "wrs_app_enable")):
        flags.append({"key": key, "label": label, "on": str(nv.get(key, "")).strip() == "1"})
    router = {}
    try:
        router = json.load(open(ROUTER_JSON)) or {}
    except Exception:
        pass
    try:
        sh = shodan_info()
    except Exception:
        sh = {}
    try:
        sk = skynet_update_info()
    except Exception:
        sk = {}
    return {
        "flags": flags,
        "signature": {"sig_version": nv.get("bwdpi_sig_ver"), "dpi_version": nv.get("bwdpi_dpi_ver"),
                      "rule_version": ex.get("rule_version"), "rule_time": ex.get("rule_time")},
        "eula": str(nv.get("TM_EULA", "")) == "1",
        "mail_alerts": str(nv.get("wrs_mail_bit", "")) not in ("", "0"),
        "router": {"model": router.get("model"), "firmware": router.get("firmware"), "uptime": router.get("uptime")},
        "shodan": {"status": (sh.get("result") or {}).get("status"), "ports": (sh.get("result") or {}).get("ports") or [],
                   "wan_ip": sh.get("wan_ip"), "enabled": sh.get("enabled")},
        "skynet": {"installed": sk.get("installed"), "latest": sk.get("latest"), "update_available": sk.get("update_available")},
        "extras_at": ex.get("at"),
    }


def config_payload():
    full = cfg()
    c = {k: v for k, v in full.items() if k not in ("ssh_key", "push_token")}  # never expose key/token material
    status = {}
    if os.path.exists(STATUS):
        try:
            status = json.load(open(STATUS))
        except Exception:
            pass
    router = {}
    if os.path.exists(ROUTER_JSON):
        try:
            r = json.load(open(ROUTER_JSON))
            router = {"model": r.get("model"), "firmware": r.get("firmware"),
                      "skynet_version": r.get("skynet_version") or "",
                      "tailmon_version": r.get("tailmon_version") or ""}
        except Exception:
            pass
    return {"demo": DEMO, "config": c, "key": key_info(full["ssh_key"]), "skynet_dir_runtime": SKYNET_DIR,
            "status": status, "router": router, "storage": storage_info(), "push": push_info(),
            "router_history": router_history_info(), "shodan": shodan_info(), "skynet_update": skynet_update_info(), "tailmon_update": tailmon_update_info(), "merlin_update": merlin_update_info(),
            "dns": dns_service.public_state(DATA), "dns_update": dns_service.project_update_info(DATA),
            "crowdsec": crowdsec_service.public_state(DATA),
            "crowdsec_update": crowdsec_update_info(),
            "argus_version": APP_VERSION, "argus_update": argus_update_info(),
            "tailnet": tailnet_summary(), "guard": tailnet_guard_info()}


# ---------------------------------------------------------------- push mode (router -> ARGUS)
def read_push_status():
    try:
        return json.load(open(PUSH_STATUS)) or {}
    except Exception:
        return {}


def push_info():
    out = {"mode": cfg().get("connection_mode", "pull"), "url": cfg().get("push_url", ""),
           "token_set": bool(cfg().get("push_token")),
           "last_processed": None, "last_rows": 0, "last_error": None, "inbox": 0, "armed": None}
    st = read_push_status()
    for k in ("last_processed", "last_rows", "last_error"):
        if k in st:
            out[k] = st[k]
    arm = read_arm()
    if arm:
        out["armed"] = {"kind": arm.get("kind"), "expires_in": max(0, int(arm.get("until", 0) - time.time()))}
    try:
        if os.path.isdir(PUSH_INBOX):
            out["inbox"] = len([f for f in os.listdir(PUSH_INBOX) if f.endswith(".bundle")])
    except Exception:
        pass
    out["mode"] = cfg().get("connection_mode", "pull")
    out["url"] = cfg().get("push_url", "")
    out["token_set"] = bool(cfg().get("push_token"))
    return out


def arm_push(kind, url=""):
    if kind not in ("install", "uninstall"):
        raise ValueError("bad kind")
    data = {"kind": kind, "until": int(time.time()) + 900, "url": url}
    if kind == "install":
        tok = cfg().get("push_token") or ""
        if not tok:
            tok = secrets.token_hex(24)
            save_config({"push_token": tok})
        data["token"] = tok
    atomic_write(PUSH_ARM, json.dumps(data).encode())
    return data


def read_arm():
    try:
        d = json.load(open(PUSH_ARM))
    except Exception:
        return None
    if not isinstance(d, dict) or d.get("until", 0) < time.time():
        return None
    return d


PUSH_AGENT_SCRIPT = r"""#!/bin/sh
# ARGUS push agent — sends new Skynet history rows to the ARGUS dashboard.
# Installed from the ARGUS Setup tab. Remove it with the uninstall command there.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
CONF=/jffs/configs/argus_push.conf
[ -f "$CONF" ] || exit 0
. "$CONF"
[ -n "$ARGUS_URL" ] && [ -n "$ARGUS_TOKEN" ] || exit 0
if ! mkdir /tmp/argus_push.lock 2>/dev/null; then exit 0; fi
trap 'rmdir /tmp/argus_push.lock 2>/dev/null' 0

SKD=$(grep -oE 'skynetloc=[^ ]+' /jffs/scripts/firewall-start 2>/dev/null | head -1 | cut -d= -f2)
if [ -z "$SKD" ]; then
  for d in /tmp/mnt/*/skynet; do [ -f "$d/history.db" ] && SKD="$d" && break; done
fi
[ -n "$SKD" ] && [ -f "$SKD/history.db" ] || exit 0
DB="$SKD/history.db"
STATE="$SKD/.argus_push_state"
LOG="$SKD/argus_push.log"
TMP=/tmp/argus_push_body.$$
TMPG=$TMP.gz
RESP=/tmp/argus_push_resp.$$

last_id=0; devhash=""; listshash=""; listsat=0; hours_seeded=0
if [ -f "$STATE" ]; then . "$STATE" 2>/dev/null; fi
now=$(date +%s)
max_id=$(sqlite3 -readonly "$DB" "SELECT coalesce(max(id),0) FROM events" 2>/dev/null)
[ -z "$max_id" ] && max_id=0
[ "$max_id" -lt "$last_id" ] && last_id=0

echo "#ARGUS-PUSH 1" > "$TMP"
sent_events=0
if [ "$max_id" -gt "$last_id" ]; then
  sqlite3 -readonly -separator "$(printf '\t')" "$DB" "SELECT id,ts,kind,src,dst,proto,coalesce(sport,''),coalesce(dport,''),len,coalesce(inif,''),coalesce(outif,''),coalesce(hex(mac),''),flags,coalesce(icmp_type,''),coalesce(icmp_code,'') FROM events WHERE id > $last_id AND id <= $max_id ORDER BY id" 2>/dev/null | awk '{print "E\t"$0}' >> "$TMP"
  sent_events=$(grep -c "^E	" "$TMP")
fi
if [ "$hours_seeded" = "1" ]; then hfrom=$((now - 3 * 3600)); else hfrom=0; fi
sqlite3 -readonly -separator "$(printf '\t')" "$DB" "SELECT hour,kind,hits,bytes FROM hours WHERE hour >= $hfrom ORDER BY hour" 2>/dev/null | awk '{print "H\t"$0}' >> "$TMP"

RINFO=/tmp/argus_rinfo.$$
{
  echo "skynetloc=$SKD"
  echo "skynetver=$(grep -m1 -oE 'v[0-9]{1,2}(\.[0-9]{1,2}){1,2}' /jffs/scripts/firewall 2>/dev/null)"
  for v in __NVRAM__; do
    printf '%s=%s\n' "$v" "$(nvram get $v 2>/dev/null)"
  done
  echo "uptime=$(cut -d' ' -f1 /proc/uptime 2>/dev/null)"
  echo "@@ROUTES@@"
  ip route 2>/dev/null | grep -E '^default '
} > "$RINFO"
b64line() {
  printf '%s\t' "$1" >> "$TMP"
  openssl base64 -A -in "$2" >> "$TMP"
  printf '\n' >> "$TMP"
}
b64line R "$RINFO"
rm -f "$RINFO"

DEV=/tmp/argus_dev.$$
{
  cat /var/lib/misc/dnsmasq.leases 2>/dev/null
  echo "@@CUSTOM@@"
  nvram get custom_clientlist 2>/dev/null
  echo "@@SETTINGS@@"
  cat "$SKD/webui/settings.js" 2>/dev/null
} > "$DEV"
new_devhash=$(md5sum "$DEV" | cut -d' ' -f1)
if [ "$new_devhash" != "$devhash" ]; then
  b64line D "$DEV"
fi
rm -f "$DEV"

new_listshash="$listshash"; lists_tried=0; new_listsat=$listsat
if [ $((now - listsat)) -ge 1800 ]; then
  lists_tried=1
  LT=/tmp/argus_lists.$$
  ( cd "$SKD/lists" 2>/dev/null || exit 1
    set --
    for f in *.ipset *.netset *.txt; do [ -f "$f" ] && set -- "$@" "$f"; done
    tar -czf "$LT" "$@" .aiprotect countries rules/.reasons ) 2>/dev/null
  if [ -s "$LT" ]; then
    new_listshash=$(md5sum "$LT" | cut -d' ' -f1)
    if [ "$new_listshash" != "$listshash" ]; then
      b64line L "$LT"
    fi
  fi
  rm -f "$LT"
fi
printf 'M\tmax_id=%s\n' "$max_id" >> "$TMP"

gzip -c "$TMP" > "$TMPG"
code=$(curl -sS -m 60 -o "$RESP" -w '%{http_code}' -H "X-Argus-Token: $ARGUS_TOKEN" -H "Content-Type: application/octet-stream" --data-binary "@$TMPG" "$ARGUS_URL/api/push/ingest" 2>/dev/null)
ok=0
grep -q '"ok":[[:space:]]*true' "$RESP" 2>/dev/null && ok=1
if [ "$ok" = "1" ]; then
  [ "$lists_tried" = "1" ] && new_listsat=$now
  {
    echo "last_id=$max_id"
    echo "hours_seeded=1"
    echo "devhash=$new_devhash"
    echo "listshash=$new_listshash"
    echo "listsat=$new_listsat"
  } > "$STATE"
  echo "ARGUS push: OK — sent $sent_events events (watermark $max_id)"
else
  msg="HTTP $code $(head -c 200 "$RESP" 2>/dev/null)"
  echo "$(date '+%Y-%m-%d %H:%M:%S') $msg" >> "$LOG"
  tail -n 200 "$LOG" > "$LOG.t" 2>/dev/null && mv "$LOG.t" "$LOG"
  echo "ARGUS push: FAILED — $msg"
fi
# Optional router-side Tailscale status feed (used by the Tailnet tab).
TSBIN=""
[ -x /opt/bin/tailscale ] && TSBIN=/opt/bin/tailscale
if [ -z "$TSBIN" ]; then TSBIN=$(which tailscale 2>/dev/null); fi
if [ -n "$TSBIN" ] && [ -x "$TSBIN" ]; then
  TST=/tmp/argus_tailscale.$$
  if "$TSBIN" status --json > "$TST" 2>/dev/null && [ -s "$TST" ]; then
    tcode=$(curl -sS -m 20 -o "$RESP" -w '%{http_code}' -H "X-Argus-Token: $ARGUS_TOKEN" -H "Content-Type: application/json" --data-binary "@$TST" "$ARGUS_URL/api/push/tailnet" 2>/dev/null)
    if grep -q '"ok":[[:space:]]*true' "$RESP" 2>/dev/null; then
      echo "ARGUS tailnet: OK"
    else
      echo "$(date '+%Y-%m-%d %H:%M:%S') tailnet HTTP $tcode $(head -c 200 "$RESP" 2>/dev/null)" >> "$LOG"
      tail -n 200 "$LOG" > "$LOG.t" 2>/dev/null && mv "$LOG.t" "$LOG"
      echo "ARGUS tailnet: FAILED — HTTP $tcode"
    fi
  fi
  rm -f "$TST"
fi
rm -f "$TMP" "$TMPG" "$RESP"
exit 0"""

PUSH_SETUP_TEMPLATE = r"""#!/bin/sh
# ARGUS push agent installer — served once by ARGUS (valid for 15 minutes).
set -e
PATH=/usr/sbin:/usr/bin:/sbin:/bin
URL="__URL__"
TOKEN="__TOKEN__"
echo "ARGUS push setup"
which sqlite3 >/dev/null 2>&1 || { echo "✗ sqlite3 not found on this router — Skynet v9 Block History needs it; update Skynet/firmware and retry."; exit 1; }
which curl >/dev/null 2>&1 || { echo "✗ curl not found on this router (needed to reach ARGUS)."; exit 1; }
which openssl >/dev/null 2>&1 || { echo "✗ openssl not found on this router (needed for the push payload)."; exit 1; }
[ -d /jffs/scripts ] || { echo "✗ /jffs/scripts is missing — enable JFFS custom scripts on the router first."; exit 1; }
SKD=$(grep -oE 'skynetloc=[^ ]+' /jffs/scripts/firewall-start 2>/dev/null | head -1 | cut -d= -f2)
if [ -z "$SKD" ]; then
  for d in /tmp/mnt/*/skynet; do [ -f "$d/history.db" ] && SKD="$d" && break; done
fi
if [ -z "$SKD" ] || [ ! -f "$SKD/history.db" ]; then
  echo "✗ Skynet folder with history.db not found. Is Skynet v9 installed with Packet Logging enabled?"
  exit 1
fi
echo "Skynet folder: $SKD"

mkdir -p /jffs/configs
umask 077
cat > /jffs/configs/argus_push.conf <<'ARGUSCONF'
ARGUS_URL="__URL__"
ARGUS_TOKEN="__TOKEN__"
ARGUSCONF
chmod 600 /jffs/configs/argus_push.conf

cat > /jffs/scripts/skynet-argus-push <<'ARGUSAGENT'
__AGENT__
ARGUSAGENT
chmod 755 /jffs/scripts/skynet-argus-push

cru d ARGUS_PUSH 2>/dev/null || true
cru a ARGUS_PUSH "* * * * * /jffs/scripts/skynet-argus-push >/dev/null 2>&1"
LINE='cru a ARGUS_PUSH "* * * * * /jffs/scripts/skynet-argus-push >/dev/null 2>&1"'
SS=/jffs/scripts/services-start
if [ ! -f "$SS" ]; then
  printf '#!/bin/sh\n%s\n' "$LINE" > "$SS"
  chmod 755 "$SS"
elif ! grep -q "skynet-argus-push" "$SS" 2>/dev/null; then
  printf '\n%s\n' "$LINE" >> "$SS"
fi
echo "Installed /jffs/scripts/skynet-argus-push and cron job ARGUS_PUSH (every minute)."
if [ -x /opt/bin/tailscale ] || which tailscale >/dev/null 2>&1; then
  echo "Tailscale detected — the agent will also send tailnet devices and traffic every minute."
else
  echo "Tailscale not detected — the Tailnet tab can still use the snapshot file or LocalAPI socket fallback."
fi
echo "Sending first batch (full Skynet history) — this can take a few seconds…"
/jffs/scripts/skynet-argus-push || true
if [ -f "$SKD/.argus_push_state" ]; then
  echo ""
  echo "✓ Connected to ARGUS. ARGUS now receives updates every minute."
  echo "  You can disable SSH again: Router WebUI → Administration → System → Enable SSH → No."
else
  echo ""
  echo "✗ The first push did not complete."
  echo "  Check that this router can reach $URL (health endpoint: $URL/healthz) and that the Setup tab shows push mode enabled."
  echo "  Log: $SKD/argus_push.log"
  exit 1
fi
"""

PUSH_UNINSTALL_SCRIPT = r"""#!/bin/sh
# ARGUS push agent uninstaller — served once by ARGUS (valid for 15 minutes).
PATH=/usr/sbin:/usr/bin:/sbin:/bin
cru d ARGUS_PUSH 2>/dev/null || true
SS=/jffs/scripts/services-start
if [ -f "$SS" ]; then
  grep -v "skynet-argus-push" "$SS" > "$SS.t" 2>/dev/null && mv "$SS.t" "$SS"
  if ! grep -qvE '^(#!/bin/sh)?[[:space:]]*$' "$SS"; then rm -f "$SS"; fi
fi
rm -f /jffs/scripts/skynet-argus-push /jffs/configs/argus_push.conf
for d in /tmp/mnt/*/skynet; do
  rm -f "$d/.argus_push_state" "$d/argus_push.log" "$d/argus_push.log.t"
done
echo "✓ ARGUS push agent removed from this router. ARGUS will show no new data until you switch connection method."
"""


def build_push_agent():
    return PUSH_AGENT_SCRIPT.replace("__NVRAM__", " ".join(WAN_NVRAM))


def push_setup_script(arm):
    url = str(arm.get("url", "")).rstrip("/")
    token = str(arm.get("token", ""))
    return (PUSH_SETUP_TEMPLATE.replace("__URL__", url).replace("__TOKEN__", token)
            .replace("__AGENT__", build_push_agent()))


def push_uninstall_script():
    return PUSH_UNINSTALL_SCRIPT


def _int_or_none(s):
    s = (s or "").strip()
    if s == "":
        return None
    try:
        return int(s)
    except Exception:
        return None


def _parse_bundle_text(txt):
    ev = []
    hrs = []
    meta = {}
    router_txt = None
    dev_blob = None
    lists_blob = None
    for line in txt.splitlines():
        if "\t" not in line:
            continue
        tag, rest = line.split("\t", 1)
        if tag == "E":
            p = rest.split("\t")
            if len(p) < 15:
                continue
            try:
                rid, ts, kind, src, dst, proto = int(p[0]), int(p[1]), int(p[2]), int(p[3]), int(p[4]), int(p[5])
                ln, flags = int(p[8]), int(p[12])
            except Exception:
                continue
            mac_hex = p[11].strip()
            try:
                mac = bytes.fromhex(mac_hex) if mac_hex else None
            except Exception:
                mac = None
            ev.append((rid, ts, kind, src, dst, proto, _int_or_none(p[6]), _int_or_none(p[7]), ln,
                       p[9] or None, p[10] or None, mac, flags, _int_or_none(p[13]), _int_or_none(p[14])))
        elif tag == "H":
            p = rest.split("\t")
            if len(p) >= 4:
                try:
                    hrs.append((int(p[0]), int(p[1]), int(p[2]), int(p[3])))
                except Exception:
                    pass
        elif tag == "R":
            try:
                router_txt = base64.b64decode(rest).decode("utf-8", "replace")
            except Exception:
                pass
        elif tag == "D":
            try:
                dev_blob = base64.b64decode(rest)
            except Exception:
                pass
        elif tag == "L":
            try:
                lists_blob = base64.b64decode(rest)
            except Exception:
                pass
        elif tag == "M":
            for kv in rest.split("\t"):
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    meta[k] = v
    return ev, hrs, meta, router_txt, dev_blob, lists_blob


def process_push_inbox():
    """Collector-side: parse bundles queued by POST /api/push/ingest and apply them."""
    global SKYNET_DIR
    store = _store
    res = {"bundles": 0, "rows": 0}
    if store is None or not os.path.isdir(PUSH_INBOX):
        return res
    try:
        files = sorted(f for f in os.listdir(PUSH_INBOX) if f.endswith(".bundle"))
    except Exception:
        return res
    if not files:
        return res
    events = []
    hours = []
    settings_text = None
    lists_blob = None
    router_txt = None
    max_id = 0
    for fn in files:
        path = os.path.join(PUSH_INBOX, fn)
        try:
            txt = open(path, "rb").read().decode("utf-8", "replace")
        except Exception:
            txt = ""
        try:
            os.remove(path)
        except Exception:
            pass
        if not txt.startswith("#ARGUS-PUSH 1\n"):
            continue
        ev, hrs, meta, rtxt, dblob, lblob = _parse_bundle_text(txt)
        events.extend(ev)
        hours.extend(hrs)
        try:
            max_id = max(max_id, int(meta.get("max_id") or 0))
        except Exception:
            pass
        if rtxt:
            router_txt = rtxt
        if lblob:
            lists_blob = lblob
        if dblob:
            try:
                atomic_write(DEV_PATH, dblob)
                _, settings_text = parse_devices_text(dblob.decode("utf-8", "replace"))
            except Exception:
                pass
        res["bundles"] += 1
    now = int(time.time())
    n = store.ingest(events, hours, settings_text=settings_text, router_max_id=max_id or None, now=now)
    res["rows"] = n
    if settings_text:
        try:
            svars = parse_settings_js(settings_text)
            if svars:
                store.sync_settings_tables(svars, now)
        except Exception:
            pass
    if router_txt:
        try:
            skdir, router = parse_router_info(router_txt)
            if skdir and _safe_skynet_dir(skdir):
                SKYNET_DIR = skdir
            atomic_write(ROUTER_JSON, json.dumps(router).encode())
        except Exception:
            pass
    if lists_blob:
        try:
            tmp = tempfile.mkdtemp(dir=DATA, prefix="lists.")
            try:
                with tarfile.open(fileobj=io.BytesIO(lists_blob), mode="r:gz") as tf:
                    tf.extractall(tmp, filter="data")
                old = LISTS_DIR + ".old"
                if os.path.isdir(old):
                    shutil.rmtree(old)
                if os.path.isdir(LISTS_DIR):
                    os.replace(LISTS_DIR, old)
                os.replace(tmp, LISTS_DIR)
                tmp = None
                if os.path.isdir(old):
                    shutil.rmtree(old)
            finally:
                if tmp and os.path.isdir(tmp):
                    shutil.rmtree(tmp)
            load_matcher()
            load_aiprotect()
        except Exception:
            pass
    mx = store.con.execute("SELECT max(ts) FROM events").fetchone()[0]
    if mx:
        store.set_meta("source_max_ts", int(mx))
        store.rebuild_days(int(mx))
    store.con.commit()
    return res



load_config()


def snapshot_cmd():
    d = SKYNET_DIR
    return ("f=%s/dash_snapshot.$$.db; sqlite3 %s/history.db \".backup '$f'\" && cat \"$f\"; rc=$?; "
            "rm -f \"$f\"; exit $rc" % (d, d))


def devices_cmd():
    d = SKYNET_DIR
    return ("cat /var/lib/misc/dnsmasq.leases 2>/dev/null; echo '@@CUSTOM@@'; "
            "nvram get custom_clientlist 2>/dev/null; echo '@@SETTINGS@@'; "
            "cat %s/webui/settings.js 2>/dev/null" % d)


LIST_FILES = [
    "IP-High-Confidence-Feed.txt", "bds_atif.ipset", "cybercrime.ipset",
    "et_compromised.ipset", "firehol_level2.netset", "firehol_level3.netset",
    "ipsum_3.ipset", "spamhaus_drop.netset",
]


def lists_cmd():
    # every enabled Skynet feed file (whatever its name), plus countries/rules/AI-Protect
    return ("cd %s/lists 2>/dev/null || exit 1; set --; for f in *.ipset *.netset *.txt; do "
            '[ -f "$f" ] && set -- "$@" "$f"; done; '
            'tar -cf - "$@" .aiprotect countries rules/.reasons' % SKYNET_DIR)

WAN_NVRAM = [
    "productid", "odmpid", "model_name", "buildno", "extendno", "webs_state_info",
    "lan_ipaddr", "lan_proto", "wans_mode", "wans_dualwan",
    "ddns_enable_x", "ddns_hostname_x",
    "wan0_ifname", "wan0_ipaddr", "wan0_realip_ip", "wan0_gateway", "wan0_dns",
    "wan0_dns1_x", "wan0_dns2_x", "wan0_proto", "wan0_state_t", "wan0_enable", "wan0_primary", "wan0_uptime",
    "wan1_ifname", "wan1_ipaddr", "wan1_realip_ip", "wan1_gateway", "wan1_dns",
    "wan1_dns1_x", "wan1_dns2_x", "wan1_proto", "wan1_state_t", "wan1_enable", "wan1_primary", "wan1_uptime",
]
# Router identity + WAN info over the same ssh session; also finds Skynet's real folder
# from the firewall-start hook (`skynetloc=`) so the collector works on any Merlin router.
def router_info_cmd():
    d = SKYNET_DIR
    fb = ""
    if d and _safe_skynet_dir(d):
        fb = "[ -z \"$sk\" ] && [ -d " + d + " ] && sk=" + d + "; "
    return (
        "sk=$(grep -oE 'skynetloc=[^ ]+' /jffs/scripts/firewall-start 2>/dev/null | head -1 | cut -d= -f2); "
        + fb +
        "[ -z \"$sk\" ] && for d in /tmp/mnt/*/skynet; do [ -f \"$d/history.db\" ] && sk=\"$d\" && break; done; "
        "echo \"skynetloc=$sk\"; "
        "echo \"skynetver=$(grep -m1 -oE 'v[0-9]{1,2}(\\.[0-9]{1,2}){1,2}' /jffs/scripts/firewall 2>/dev/null)\"; "
        "echo \"tailmonver=$(grep -m1 '^version=' /jffs/scripts/tailmon.sh 2>/dev/null | cut -d= -f2 | tr -d '\"')\"; "
        "for v in " + " ".join(WAN_NVRAM) + "; do printf '%s=%s\\n' \"$v\" \"$(nvram get $v 2>/dev/null)\"; done; "
        "echo \"uptime=$(cut -d' ' -f1 /proc/uptime 2>/dev/null)\"; "
        "echo '@@ROUTES@@'; "
        "ip route 2>/dev/null | grep -E '^default '"
    )


def parse_router_info(text):
    """Parse ROUTER_INFO_CMD -> (skynetloc, router dict)."""
    nv, _, routes_txt = text.partition("@@ROUTES@@")
    nvram = {}
    for line in nv.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            nvram[k.strip()] = v.strip()
    routes = [r for r in routes_txt.splitlines() if r.strip()][:6]
    active = set()
    for line in routes:
        parts = line.split()
        if "dev" in parts and parts.index("dev") + 1 < len(parts):
            active.add(parts[parts.index("dev") + 1])

    def g(k):
        return nvram.get(k, "").strip()

    model = g("productid") or g("odmpid") or g("model_name")
    fw = ""
    wsi = g("webs_state_info")
    if wsi:
        parts = wsi.replace("_", ".").split(".")
        if len(parts) >= 4:
            fw = ".".join(parts[:-1]) + "_" + parts[-1]
        else:
            fw = wsi.replace("_", ".")
    if not fw and g("buildno"):
        fw = g("buildno") + ("." + g("extendno") if g("extendno") not in ("", "0") else "")
    try:
        uptime = int(float(g("uptime")))
    except Exception:
        uptime = None
    dual = [x for x in g("wans_dualwan").split() if x and x != "none"]
    wans = []
    for idx in (0, 1):
        pre = "wan%d_" % idx
        if idx == 1 and len(dual) < 2 and not g(pre + "ifname"):
            continue
        ip = g(pre + "ipaddr")
        if not ip or ip == "0.0.0.0":
            ip = g(pre + "realip_ip")
        dns_raw = g(pre + "dns")
        if not dns_raw:
            dns_raw = " ".join(x for x in (g(pre + "dns1_x"), g(pre + "dns2_x")) if x)
        ifname = g(pre + "ifname")
        connected = g(pre + "state_t") == "2"
        up = g(pre + "uptime")
        wans.append({
            "id": idx,
            "ifname": ifname,
            "proto": g(pre + "proto"),
            "ip": ip,
            "gateway": "" if g(pre + "gateway") in ("", "0.0.0.0") else g(pre + "gateway"),
            "dns": [d for d in dns_raw.split() if d],
            "connected": connected,
            "enabled": g(pre + "enable") == "1",
            "primary": g(pre + "primary") == "1",
            "active": (ifname in active) if active else connected,
            "uptime": int(up) if up.isdigit() else None,
        })
    mode_raw = g("wans_mode")
    mode = {"fo": "failover", "lb": "load balance"}.get(mode_raw, mode_raw or "single")
    ddns = g("ddns_hostname_x") if g("ddns_enable_x") == "1" else ""
    return g("skynetloc"), {
        "model": model, "firmware": fw, "uptime": uptime,
        "skynet_version": g("skynetver").lstrip("vV"),
        "tailmon_version": g("tailmonver").lstrip("vV").strip(),
        "lan_ip": g("lan_ipaddr"), "lan_proto": g("lan_proto"),
        "wan_mode": mode, "wan_mode_raw": mode_raw, "dualwan": dual,
        "wans": wans, "ddns": ddns, "routes": routes,
        "at": int(time.time()),
    }

# Skynet's history.db kinds
KINDS = [("in", 1), ("out", 2), ("invalid", 3), ("iot", 4), ("list", 5)]
KIND_KEYS = dict((k, name) for name, k in KINDS)
EMPTY_TOTALS = {"in": 0, "out": 0, "invalid": 0, "iot": 0, "list": 0}

_matcher = None          # {"feeds": {...}, "countries": {...}, "rules": [...]}
_lists_at = 0.0
_country_db = None       # (starts, ends, ccs)
_country_db_at = 0.0
_store = None
_ov_cache = {}
_ov_lock = threading.Lock()


# ---------------------------------------------------------------- helpers
def ip2str(v):
    if v is None:
        return ""
    try:
        return ".".join(str(b) for b in struct.pack("!I", int(v) & 0xFFFFFFFF))
    except Exception:
        return str(v)


def atomic_write(path, data: bytes):
    """Write bytes atomically using a unique temp file beside the target.

    A fixed ``<path>.tmp`` lets concurrent writers clobber each other's temp
    file; mkstemp also gives the file mode 600, which suits config/secret data.
    """
    target_dir = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=target_dir)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def ssh_bytes(cmd, timeout=90, override=None):
    p = subprocess.run(ssh_base(override) + [cmd], capture_output=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.decode("utf-8", "replace").strip()[:300] or f"ssh exit {p.returncode}")
    return p.stdout


def parse_devices_text(text):
    """Returns (names_by_ip, settings_text)."""
    names = {}
    if not text:
        return names, ""
    rest, _, settings = text.partition("@@SETTINGS@@")
    leases, _, custom = rest.partition("@@CUSTOM@@")
    lease_macs = []
    for line in leases.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            mac, ip, host = parts[1].upper(), parts[2], parts[3]
            lease_macs.append((ip, mac))
            if host and host != "*":
                names[ip] = host
    for entry in custom.strip().split("<"):
        bits = entry.split(">")
        if len(bits) >= 2 and bits[1]:
            mac = bits[1].strip().upper()
            if mac and bits[0]:
                names.setdefault("mac:" + mac, bits[0])
    for ip, mac in lease_macs:
        if ip not in names and ("mac:" + mac) in names:
            names[ip] = names["mac:" + mac]
    names = {ip: n for ip, n in names.items() if not ip.startswith("mac:")}
    return names, settings


_DEVICE_NAMES_CACHE = {"sig": None, "names": {}}


def load_device_names():
    """Return map IP -> device name from devices.txt, cached by mtime/size.

    The collector rewrites devices.txt as router leases change; re-parsing it
    on every overview/insights request is unnecessary while it is unchanged.
    """
    try:
        st = os.stat(DEV_PATH)
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        return {}
    if _DEVICE_NAMES_CACHE["sig"] == sig:
        return dict(_DEVICE_NAMES_CACHE["names"])
    try:
        with open(DEV_PATH, errors="replace") as fh:
            names = parse_devices_text(fh.read())[0]
    except Exception:
        return {}
    _DEVICE_NAMES_CACHE["sig"] = sig
    _DEVICE_NAMES_CACHE["names"] = names
    return dict(names)


def dns_client_names():
    """IP -> hostname/device-name map for the DNS tab, using router clients then device names."""
    names = load_device_names()
    try:
        if _store is not None:
            con = _store.reader()
            try:
                for ip, name, hostname in con.execute("SELECT ip, name, hostname FROM router_clients"):
                    if ip:
                        label = (name or hostname or "").strip()
                        if label:
                            names[ip] = label
            finally:
                con.close()
    except Exception:
        pass
    return names


# ---------------------------------------------------------------- ban-list attribution
def _cidr_lines(path):
    ranges = []
    try:
        fh = open(path, errors="replace")
    except OSError:
        return ranges
    with fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            tok = line.split()[0].split("#")[0].split(";")[0]
            try:
                net = ipaddress.ip_network(tok, strict=False)
            except ValueError:
                continue
            if net.version == 4:
                ranges.append((int(net.network_address), int(net.broadcast_address)))
    return ranges


def _merge(ranges):
    merged = []
    for a, b in sorted(ranges):
        if merged and a <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    return merged


def _prep(ranges):
    merged = _merge(ranges)
    return [a for a, _ in merged], merged


def _in(starts, merged, ip_int):
    j = bisect.bisect_right(starts, ip_int) - 1
    return j >= 0 and merged[j][0] <= ip_int <= merged[j][1]


def parse_rules(path):
    rules = []
    try:
        fh = open(path, errors="replace")
    except OSError:
        return rules
    with fh:
        for line in fh:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 5 or parts[1] != "ban":
                continue
            try:
                net = ipaddress.ip_network(parts[3], strict=False)
            except ValueError:
                continue
            if net.version == 4:
                rules.append((int(net.network_address), int(net.broadcast_address), parts[4]))
    return rules


def load_matcher():
    global _matcher
    feeds = {}
    if os.path.isdir(LISTS_DIR):
        for fn in sorted(os.listdir(LISTS_DIR)):
            if fn.startswith(".") or fn in ("countries", "rules"):
                continue
            if not fn.endswith((".ipset", ".netset", ".txt")):
                continue
            p = os.path.join(LISTS_DIR, fn)
            if os.path.isfile(p):
                feeds[fn] = _prep(_cidr_lines(p))
    countries = {}
    cdir = os.path.join(LISTS_DIR, "countries")
    if os.path.isdir(cdir):
        for fn in sorted(os.listdir(cdir)):
            if fn.endswith(".zone"):
                countries[fn[:-5].lower()] = _prep(_cidr_lines(os.path.join(cdir, fn)))
    rules = parse_rules(os.path.join(LISTS_DIR, "rules", ".reasons"))
    _matcher = {"feeds": feeds, "countries": countries, "rules": rules, "at": int(time.time())}


def pull_lists():
    raw = ssh_bytes(lists_cmd(), timeout=120)
    tmp = tempfile.mkdtemp(dir=DATA, prefix="lists.")
    try:
        with tarfile.open(fileobj=io.BytesIO(raw)) as tf:
            tf.extractall(tmp, filter="data")
        old = LISTS_DIR + ".old"
        if os.path.isdir(old):
            shutil.rmtree(old)
        if os.path.isdir(LISTS_DIR):
            os.replace(LISTS_DIR, old)
        os.replace(tmp, LISTS_DIR)
        tmp = None
        if os.path.isdir(old):
            shutil.rmtree(old)
    finally:
        if tmp and os.path.isdir(tmp):
            shutil.rmtree(tmp)
    load_matcher()
    load_aiprotect()


def filters_for_int(ip_int):
    m = _matcher
    if not m or ip_int is None:
        return []
    out = []
    for fn, (starts, merged) in m["feeds"].items():
        if _in(starts, merged, ip_int):
            out.append("BanMalware: " + fn)
    for cc, (starts, merged) in m["countries"].items():
        if _in(starts, merged, ip_int):
            out.append("Country: " + cc)
    for a, b, reason in m["rules"]:
        if a <= ip_int <= b and reason not in out:
            out.append(reason)
    return out


def filters_for(ip):
    try:
        return filters_for_int(int(ipaddress.ip_address(ip)))
    except ValueError:
        return []


# ---------------------------------------------------------------- settings.js parser
_NUMBER_RE = re.compile(r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?")
_WORD_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")


class _JP:
    """Minimal JS-literal reader: objects, arrays, 'strings', numbers, true/false/null."""
    def __init__(self, s, i=0):
        self.s = s
        self.i = i

    def ws(self):
        s, n = self.s, len(self.s)
        while self.i < n and s[self.i] in " \t\r\n":
            self.i += 1

    def val(self):
        self.ws()
        c = self.s[self.i]
        if c == "{":
            return self.obj()
        if c == "[":
            return self.arr()
        if c in "'\"":
            return self.string(c)
        m = _NUMBER_RE.match(self.s, self.i)
        if m:
            self.i = m.end()
            txt = m.group()
            return float(txt) if ("." in txt or "e" in txt.lower()) else int(txt)
        m = _WORD_RE.match(self.s, self.i)
        if m:
            w = m.group()
            self.i = m.end()
            if w == "true":
                return True
            if w == "false":
                return False
            if w in ("null", "undefined"):
                return None
            return w  # unknown identifier (e.g. a variable reference) — keep the text
        raise ValueError("unexpected %r at %d" % (c, self.i))

    def string(self, q):
        self.i += 1
        out = []
        s = self.s
        while self.i < len(s):
            c = s[self.i]
            if c == "\\":
                nxt = s[self.i + 1] if self.i + 1 < len(s) else ""
                self.i += 2
                if nxt == "n":
                    out.append("\n")
                elif nxt == "t":
                    out.append("\t")
                elif nxt == "u" and self.i + 4 <= len(s):
                    try:
                        out.append(chr(int(s[self.i:self.i + 4], 16)))
                    except ValueError:
                        pass
                    self.i += 4
                else:
                    out.append(nxt)
            elif c == q:
                self.i += 1
                return "".join(out)
            else:
                out.append(c)
                self.i += 1
        return "".join(out)

    def arr(self):
        self.i += 1
        out = []
        self.ws()
        if self.s[self.i] == "]":
            self.i += 1
            return out
        while True:
            out.append(self.val())
            self.ws()
            c = self.s[self.i]
            if c == ",":
                self.i += 1
                continue
            if c == "]":
                self.i += 1
                return out
            raise ValueError("bad array at %d" % self.i)

    def obj(self):
        self.i += 1
        out = {}
        self.ws()
        if self.s[self.i] == "}":
            self.i += 1
            return out
        while True:
            self.ws()
            c = self.s[self.i]
            if c in "'\"":
                key = self.string(c)
            else:
                m = _WORD_RE.match(self.s, self.i) or _NUMBER_RE.match(self.s, self.i)
                if not m:
                    raise ValueError("bad key at %d" % self.i)
                key = m.group()
                self.i = m.end()
            self.ws()
            if self.s[self.i] != ":":
                raise ValueError("expected : at %d" % self.i)
            self.i += 1
            out[str(key)] = self.val()
            self.ws()
            c = self.s[self.i]
            if c == ",":
                self.i += 1
                continue
            if c == "}":
                self.i += 1
                return out
            raise ValueError("bad object at %d" % self.i)


def parse_settings_js(text):
    """Extract the `var NAME = <literal>;` values from Skynet's webui/settings.js."""
    out = {}
    if not text:
        return out
    for m in re.finditer(r"(?:^|[\n;])\s*var\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*", text):
        name = m.group(1)
        try:
            out[name] = _JP(text, m.end()).val()
        except Exception:
            continue
    return out


def load_aiprotect():
    """Parse lists/.aiprotect (domain~first~last~verdict~ips~meta) into the store."""
    if _store is None:
        return
    path = os.path.join(LISTS_DIR, ".aiprotect")
    rows = []
    if os.path.isfile(path):
        now = int(time.time())
        try:
            for line in open(path, errors="replace"):
                line = line.strip()
                if not line:
                    continue
                p = line.split("~")
                if len(p) < 5:
                    continue
                def _int(x):
                    try:
                        return int(x)
                    except Exception:
                        return 0
                rows.append((p[0], _int(p[1]), _int(p[2]), p[3], p[4], p[5] if len(p) > 5 else "", now))
        except Exception:
            return
    try:
        _store.replace_aiprotect(rows, int(time.time()))
    except Exception:
        pass


# ---------------------------------------------------------------- country db (ipdeny)
def pull_country_db():
    global _country_db_at
    raw = urllib.request.urlopen(COUNTRY_DB_URL, timeout=120).read()
    if len(raw) < 10000:
        raise RuntimeError("country db download too small")
    atomic_write(COUNTRY_DB, raw)
    _country_db_at = time.time()
    load_country_db()


def load_country_db():
    global _country_db
    if not os.path.isfile(COUNTRY_DB):
        return
    entries = []
    try:
        with tarfile.open(COUNTRY_DB, "r:gz") as tf:
            for m in tf.getmembers():
                if not m.name.endswith(".zone"):
                    continue
                cc = os.path.basename(m.name)[:-5].upper()
                if cc == "ZZ" or len(cc) != 2:
                    continue  # ZZ is ipdeny's catch-all that overlaps every country
                fh = tf.extractfile(m)
                if fh is None:
                    continue
                for line in fh.read().decode("utf-8", "replace").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    try:
                        net = ipaddress.ip_network(line, strict=False)
                    except ValueError:
                        continue
                    if net.version == 4:
                        entries.append((int(net.network_address), int(net.broadcast_address), cc))
    except Exception:
        return
    entries.sort()
    starts, ends, ccs = [], [], []
    for a, b, cc in entries:
        if ends and a <= ends[-1]:
            if b > ends[-1]:
                ends[-1] = b
            continue
        # (zones are disjoint across countries once ZZ is skipped)
        starts.append(a); ends.append(b); ccs.append(cc)
    _country_db = (starts, ends, ccs)


def country_for_int(ip_int):
    db = _country_db
    if not db or ip_int is None:
        return ""
    i = int(ip_int) & 0xFFFFFFFF
    # private / loopback / link-local / multicast get no country
    if (i >> 24) in (10, 127) or (i >> 16) == 0xA9FE or (i >> 20) == 0xAC1 or (i >> 16) == 0xC0A8:
        return ""
    if i >= 0xE0000000:
        return ""
    starts, ends, ccs = db
    j = bisect.bisect_right(starts, i) - 1
    if j >= 0 and starts[j] <= i <= ends[j]:
        return ccs[j]
    return ""


def country_for(ip):
    try:
        return country_for_int(struct.unpack("!I", bytes(int(x) for x in ip.split(".")))[0])
    except Exception:
        return ""


# ---------------------------------------------------------------- collector
# ---------------------------------------------------------------- notifications / alerts
NOTIFY_JSON = os.path.join(DATA, "notify.json")
NOTIFY_LOCK = threading.Lock()
SEV_RANK = {"info": 0, "warning": 1, "critical": 2}
CHANNEL_DEFS = {
    "pushover": {
        "label": "Pushover", "desc": "Mobile push through Pushover (api.pushover.net).",
        "secrets": ["token", "user"],
        "fields": [
            {"key": "token", "label": "API token", "type": "password"},
            {"key": "user", "label": "User key", "type": "password"},
            {"key": "device", "label": "Device (optional)", "type": "text"},
            {"key": "sound", "label": "Sound (optional)", "type": "text"},
        ],
        "defaults": {"enabled": False, "min_severity": "warning", "token": "", "user": "", "device": "", "sound": ""},
    },
    "ntfy": {
        "label": "ntfy", "desc": "Push through ntfy.sh or your own ntfy server.",
        "secrets": ["token"],
        "fields": [
            {"key": "url", "label": "Server URL", "type": "text"},
            {"key": "topic", "label": "Topic", "type": "text"},
            {"key": "token", "label": "Access token (optional)", "type": "password"},
        ],
        "defaults": {"enabled": False, "min_severity": "warning", "url": "https://ntfy.sh", "topic": "", "token": ""},
    },
    "webhook": {
        "label": "Webhook", "desc": "POST a JSON event to any URL (Home Assistant, n8n, Slack/Discord relay, custom script).",
        "secrets": ["secret"],
        "fields": [
            {"key": "url", "label": "URL", "type": "text"},
            {"key": "secret", "label": "Shared secret (optional header)", "type": "password"},
        ],
        "defaults": {"enabled": False, "min_severity": "warning", "url": "", "secret": ""},
    },
    "ai_webhook": {
        "label": "AI agent webhook",
        "desc": "POST a signed JSON alert to an AI agent or automation receiver that can investigate through ARGUS MCP.",
        "secrets": ["secret"],
        "fields": [
            {"key": "url", "label": "Receiver URL", "type": "text"},
            {"key": "secret", "label": "HMAC signing secret (required)", "type": "password"},
        ],
        "defaults": {"enabled": False, "min_severity": "warning", "url": "", "secret": ""},
    },
    "smtp": {
        "label": "Email (SMTP)", "desc": "Send plain-text alerts and digests through any SMTP server.",
        "secrets": ["password"],
        "fields": [
            {"key": "host", "label": "SMTP host", "type": "text"},
            {"key": "port", "label": "Port", "type": "number"},
            {"key": "security", "label": "TLS mode", "type": "select", "options": ["starttls", "ssl", "none"]},
            {"key": "username", "label": "Username", "type": "text"},
            {"key": "password", "label": "Password", "type": "password"},
            {"key": "from", "label": "From address", "type": "text"},
            {"key": "to", "label": "To address(es), comma separated", "type": "text"},
            {"key": "subject_prefix", "label": "Subject prefix", "type": "text"},
        ],
        "defaults": {"enabled": False, "min_severity": "info", "host": "", "port": 587, "security": "starttls",
                     "username": "", "password": "", "from": "", "to": "", "subject_prefix": "[ARGUS]"},
    },
    "telegram": {
        "label": "Telegram", "desc": "Send messages through a Telegram bot.",
        "secrets": ["bot_token"],
        "fields": [
            {"key": "bot_token", "label": "Bot token", "type": "password"},
            {"key": "chat_id", "label": "Chat ID", "type": "text"},
        ],
        "defaults": {"enabled": False, "min_severity": "warning", "bot_token": "", "chat_id": ""},
    },
}
RULE_DEFS = [
    {"id": "collector_unreachable", "label": "Collector cannot reach the router",
     "desc": "No successful SSH sync for the configured number of minutes in pull mode.",
     "severity": "critical", "cooldown_min": 120, "enabled": False,
     "params": [{"key": "minutes", "label": "Minutes without a sync", "type": "number", "min": 2, "max": 1440, "default": 10}]},
    {"id": "push_stale", "label": "Push agent stale",
     "desc": "No push from the router for the configured number of minutes in push mode.",
     "severity": "critical", "cooldown_min": 120, "enabled": False,
     "params": [{"key": "minutes", "label": "Minutes without a push", "type": "number", "min": 2, "max": 1440, "default": 10}]},
    {"id": "outbound_block", "label": "Outbound block from a LAN device",
     "desc": "Skynet blocked an outbound connection (kind 2). Includes the LAN source and count.",
     "severity": "warning", "cooldown_min": 60, "enabled": False,
     "params": [{"key": "window_min", "label": "Window (minutes)", "type": "number", "min": 1, "max": 1440, "default": 15},
                {"key": "min_hits", "label": "Minimum hits", "type": "number", "min": 1, "max": 100000, "default": 1}]},
    {"id": "port_scan", "label": "Port scan detected",
     "desc": "One inbound source hit many distinct destination ports in the window.",
     "severity": "warning", "cooldown_min": 120, "enabled": False,
     "params": [{"key": "window_min", "label": "Window (minutes)", "type": "number", "min": 1, "max": 1440, "default": 10},
                {"key": "min_ports", "label": "Distinct destination ports", "type": "number", "min": 5, "max": 5000, "default": 50}]},
    {"id": "attack_spike", "label": "Inbound attack spike",
     "desc": "Inbound block count in the window crosses the threshold.",
     "severity": "warning", "cooldown_min": 60, "enabled": False,
     "params": [{"key": "window_min", "label": "Window (minutes)", "type": "number", "min": 1, "max": 1440, "default": 10},
                {"key": "min_hits", "label": "Minimum inbound hits", "type": "number", "min": 10, "max": 1000000, "default": 500}]},
    {"id": "new_client", "label": "New client joined the network",
     "desc": "A client first seen in the window after the initial device seed.",
     "severity": "warning", "cooldown_min": 1440, "enabled": False,
     "params": [{"key": "window_min", "label": "Window (minutes)", "type": "number", "min": 1, "max": 1440, "default": 15}]},
    {"id": "aiprotection_event", "label": "AiProtection event",
     "desc": "New Trend Micro AiProtection event (malware, C&C, vulnerability).",
     "severity": "warning", "cooldown_min": 60, "enabled": False,
     "params": [{"key": "window_min", "label": "Window (minutes)", "type": "number", "min": 1, "max": 1440, "default": 10}]},
    {"id": "tailnet_offline", "label": "Tailscale node went offline",
     "desc": "A tailnet device that was online is now offline in the current Tailscale status.",
     "severity": "warning", "cooldown_min": 360, "enabled": False, "params": []},
    {"id": "wan_exposure_change", "label": "WAN exposure changed",
     "desc": "Shodan InternetDB reports a new open port or CVE on the router WAN IP (when WAN exposure checks are on).",
     "severity": "warning", "cooldown_min": 360, "enabled": False, "params": []},
    {"id": "skynet_update", "label": "Skynet update available",
     "desc": "The update check found a newer Skynet version than the router reports.",
     "severity": "warning", "cooldown_min": 10080, "enabled": False, "params": []},
    {"id": "software_updates", "label": "Software updates available",
     "desc": "Any configured software product reports a newer version: ARGUS, Skynet, TAILMON, Asuswrt-Merlin, the enabled DNS source or CrowdSec.",
     "severity": "warning", "cooldown_min": 10080, "enabled": False, "params": []},
    {"id": "feed_unhealthy", "label": "Skynet feed unhealthy",
     "desc": "A Skynet feed or country zone is failed or serving from a cached source.",
     "severity": "warning", "cooldown_min": 360, "enabled": False, "params": []},
    {"id": "router_login_failures", "label": "Router login failures",
     "desc": "Repeated auth failures in router syslog during the window.",
     "severity": "warning", "cooldown_min": 60, "enabled": False,
     "params": [{"key": "window_min", "label": "Window (minutes)", "type": "number", "min": 1, "max": 1440, "default": 10},
                {"key": "min_hits", "label": "Minimum failures", "type": "number", "min": 1, "max": 100000, "default": 5}]},
    {"id": "router_config_change", "label": "Router configuration change",
     "desc": "System syslog shows an upgrade, reboot, rc_service change or restart.",
     "severity": "warning", "cooldown_min": 60, "enabled": False,
     "params": [{"key": "window_min", "label": "Window (minutes)", "type": "number", "min": 1, "max": 1440, "default": 5}]},
]
RULE_BY_ID = {r["id"]: r for r in RULE_DEFS}


def _rule_defaults(rd):
    d = {"enabled": bool(rd.get("enabled", False)), "severity": rd.get("severity", "warning"),
         "cooldown_min": int(rd.get("cooldown_min", 60)), "channels": []}
    for pd in rd.get("params", []):
        d[pd["key"]] = pd.get("default")
    return d


def _notify_default_config():
    return {
        "channels": {cid: json.loads(json.dumps(meta["defaults"])) for cid, meta in CHANNEL_DEFS.items()},
        "rules": {rd["id"]: _rule_defaults(rd) for rd in RULE_DEFS},
        "quiet_hours": {"enabled": False, "start": "22:00", "end": "07:00"},
        "digest": {"enabled": False, "frequency": "daily", "time": "08:00", "weekday": 0, "channels": []},
    }


def _deep_merge(base, extra):
    out = dict(base)
    for k, v in (extra or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_notify():
    base = _notify_default_config()
    try:
        raw = json.load(open(NOTIFY_JSON)) if os.path.isfile(NOTIFY_JSON) else {}
    except Exception:
        raw = {}
    return _deep_merge(base, raw if isinstance(raw, dict) else {})


def _save_notify(cfgd):
    atomic_write(NOTIFY_JSON, (json.dumps(cfgd, indent=1) + "\n").encode())
    try:
        os.chmod(NOTIFY_JSON, 0o600)
    except Exception:
        pass


def _notify_public(cfgd=None):
    c = json.loads(json.dumps(cfgd if cfgd is not None else load_notify()))
    for cid, meta in CHANNEL_DEFS.items():
        ch = c.get("channels", {}).get(cid)
        if not isinstance(ch, dict):
            continue
        for sec in meta.get("secrets", []):
            ch["has_" + sec] = bool(str(ch.pop(sec, "") or ""))
    return c


def _coerce_bool(value):
    """Parse Boolean API input; returns True/False, or None when invalid."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        s = value.strip().lower()
        if s in ("1", "true", "on", "yes"):
            return True
        if s in ("0", "false", "off", "no", ""):
            return False
        return None
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    return None


def _notify_merge(cur, patch):
    if not isinstance(patch, dict):
        return None, "bad notification config"
    cur = json.loads(json.dumps(cur))
    ch_in = patch.get("channels") if isinstance(patch.get("channels"), dict) else {}
    for cid, meta in CHANNEL_DEFS.items():
        inc = ch_in.get(cid)
        if not isinstance(inc, dict):
            continue
        dst = cur.setdefault("channels", {}).setdefault(cid, json.loads(json.dumps(meta["defaults"])))
        if "enabled" in inc:
            enabled = _coerce_bool(inc["enabled"])
            if enabled is None:
                return None, "%s: enabled must be true or false" % cid
            dst["enabled"] = enabled
        if inc.get("min_severity") in SEV_RANK:
            dst["min_severity"] = inc["min_severity"]
        for f in meta["fields"]:
            k = f["key"]
            if k not in inc:
                continue
            v = inc.get(k)
            if k in meta["secrets"]:
                if isinstance(v, str) and v.strip():
                    dst[k] = v.strip()[:600]
                continue
            if f.get("type") == "number":
                try:
                    dst[k] = int(v)
                except Exception:
                    return None, "%s: %s must be a number" % (cid, f["label"])
            elif f.get("options"):
                if v in f["options"]:
                    dst[k] = v
                else:
                    return None, "%s: invalid %s" % (cid, f["label"])
            else:
                dst[k] = str(v if v is not None else "").strip()[:600]
        if cid in ("ntfy", "webhook", "ai_webhook") and dst.get("url") and not re.match(r"^https?://", str(dst["url"])):
            return None, "%s: URL must start with http:// or https://" % cid
        if cid == "smtp":
            try:
                dst["port"] = int(dst.get("port") or 587)
            except Exception:
                return None, "smtp: port must be a number"
            if not 1 <= dst["port"] <= 65535:
                return None, "smtp: port must be 1-65535"
    r_in = patch.get("rules") if isinstance(patch.get("rules"), dict) else {}
    for rd in RULE_DEFS:
        rid = rd["id"]
        inc = r_in.get(rid)
        if not isinstance(inc, dict):
            continue
        dst = cur.setdefault("rules", {}).setdefault(rid, _rule_defaults(rd))
        if "enabled" in inc:
            enabled = _coerce_bool(inc["enabled"])
            if enabled is None:
                return None, "%s: enabled must be true or false" % rid
            dst["enabled"] = enabled
        if inc.get("severity") in SEV_RANK:
            dst["severity"] = inc["severity"]
        if "cooldown_min" in inc:
            try:
                dst["cooldown_min"] = max(1, min(10080, int(inc["cooldown_min"])))
            except Exception:
                return None, "%s: cooldown must be a number" % rid
        if isinstance(inc.get("channels"), list):
            dst["channels"] = [c for c in inc["channels"] if c in CHANNEL_DEFS]
        for pd in rd.get("params", []):
            k = pd["key"]
            if k not in inc:
                continue
            try:
                iv = int(inc[k])
            except Exception:
                return None, "%s: %s must be a number" % (rid, pd["label"])
            lo, hi = pd.get("min", 1), pd.get("max", 1000000)
            if not lo <= iv <= hi:
                return None, "%s: %s must be between %s and %s" % (rid, pd["label"], lo, hi)
            dst[k] = iv
    q = patch.get("quiet_hours")
    if isinstance(q, dict):
        dst = cur.setdefault("quiet_hours", {"enabled": False, "start": "22:00", "end": "07:00"})
        if "enabled" in q:
            enabled = _coerce_bool(q["enabled"])
            if enabled is None:
                return None, "quiet hours enabled must be true or false"
            dst["enabled"] = enabled
        for k in ("start", "end"):
            if k in q:
                v = str(q.get(k) or "").strip()
                if not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", v):
                    return None, "quiet hours must be HH:MM"
                dst[k] = v
    dg = patch.get("digest")
    if isinstance(dg, dict):
        dst = cur.setdefault("digest", {"enabled": False, "frequency": "daily", "time": "08:00", "weekday": 0, "channels": []})
        if "enabled" in dg:
            enabled = _coerce_bool(dg["enabled"])
            if enabled is None:
                return None, "digest enabled must be true or false"
            dst["enabled"] = enabled
        if dg.get("frequency") in ("daily", "weekly"):
            dst["frequency"] = dg["frequency"]
        if "time" in dg:
            v = str(dg.get("time") or "").strip()
            if not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", v):
                return None, "digest time must be HH:MM"
            dst["time"] = v
        if "weekday" in dg:
            try:
                dst["weekday"] = max(0, min(6, int(dg["weekday"])))
            except Exception:
                dst["weekday"] = 0
        if isinstance(dg.get("channels"), list):
            dst["channels"] = [c for c in dg["channels"] if c in CHANNEL_DEFS]
    return cur, None


def _notify_apply(patch):
    with NOTIFY_LOCK:
        cur = load_notify()
        merged, err = _notify_merge(cur, patch)
        if err:
            return None, err
        _save_notify(merged)
        return merged, None


def _alert_log(ts, event, severity, title, message, channel, status, error=None):
    # Use a short-lived connection so the HTTP server thread can log test deliveries safely.
    try:
        con = sqlite3.connect(STORE_PATH, timeout=30)
        try:
            con.execute(
                "INSERT INTO alert_log(ts,event,severity,title,message,channel,status,error) VALUES(?,?,?,?,?,?,?,?)",
                (int(ts), str(event)[:80], str(severity)[:16], str(title)[:240], str(message)[:4000], str(channel)[:40],
                 str(status)[:24], (str(error)[:500] if error else None)))
            con.commit()
        finally:
            con.close()
    except Exception:
        pass


def _alert_recent_log(limit=60):
    out = []
    try:
        con = sqlite3.connect(STORE_PATH, timeout=30)
        try:
            cur = con.execute(
                "SELECT ts,event,severity,title,message,channel,status,error FROM alert_log ORDER BY id DESC LIMIT ?",
                (int(limit),))
            for r in cur.fetchall():
                out.append(dict(ts=r[0], event=r[1], severity=r[2], title=r[3], message=r[4], channel=r[5], status=r[6], error=r[7]))
        finally:
            con.close()
    except Exception:
        pass
    return out


def _notify_state_get(key):
    key = str(key)
    try:
        row = _store.con.execute("SELECT last_sent,last_value,count FROM alert_state WHERE key=?", (key,)).fetchone()
        if row:
            return {"last_sent": int(row[0] or 0), "last_value": row[1], "count": int(row[2] or 0)}
    except Exception:
        pass
    return None


def _notify_state_set(key, now, value=None):
    key = str(key)
    try:
        _store.con.execute(
            "INSERT INTO alert_state(key,last_sent,last_value,count) VALUES(?,?,?,1) "
            "ON CONFLICT(key) DO UPDATE SET last_sent=excluded.last_sent, last_value=excluded.last_value, count=count+1",
            (key, int(now), None if value is None else str(value)))
        _store.con.commit()
    except Exception:
        pass


def _alert_allowed(rule_key, cooldown_min, now):
    st = _notify_state_get(rule_key)
    if st and int(st.get("last_sent") or 0) and now - int(st["last_sent"]) < max(1, int(cooldown_min)) * 60:
        return False
    return True


def _http_post(url, data, headers=None, timeout=12):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return int(r.status), r.read(8192)
    except urllib.error.HTTPError as e:
        try:
            body = e.read(2048)
        except Exception:
            body = b""
        return int(e.code), body


def _redact_secrets(ch, text):
    """Remove channel secret values from an error before logging or returning it."""
    out = str(text or "")
    for k, v in (ch or {}).items():
        if k in ("token", "user", "secret", "password", "bot_token") and isinstance(v, str) and len(v) >= 4:
            out = out.replace(v, "***")
    return out[:240]


def _send_channel(cid, ch, event):
    """Send one alert through one channel -> (ok, error or None)."""
    msg = str(event.get("message") or "")
    title = str(event.get("title") or "ARGUS alert")
    sev = str(event.get("severity") or "warning")
    try:
        if cid == "pushover":
            token = str(ch.get("token") or "").strip()
            user = str(ch.get("user") or "").strip()
            if not token or not user:
                return False, "Pushover token and user key are required"
            form = {"token": token, "user": user, "title": title[:250], "message": msg[:1024],
                    "priority": "1" if sev == "critical" else "0"}
            if ch.get("device"):
                form["device"] = str(ch["device"])[:100]
            if ch.get("sound"):
                form["sound"] = str(ch["sound"])[:100]
            code, body = _http_post("https://api.pushover.net/1/messages.json", urllib.parse.urlencode(form).encode(),
                                    {"Content-Type": "application/x-www-form-urlencoded"})
            if code != 200:
                return False, "Pushover HTTP %d %s" % (code, body[:160].decode("utf-8", "replace"))
            try:
                data = json.loads(body.decode("utf-8", "replace"))
                if data.get("status") == 1:
                    return True, None
                return False, str(data.get("errors") or data.get("error") or "Pushover rejected message")[:200]
            except Exception:
                return False, "Pushover returned an unexpected response"
        if cid == "ai_webhook":
            url = str(ch.get("url") or "").strip()
            secret = str(ch.get("secret") or "").strip()
            if not url:
                return False, "AI agent webhook URL is required"
            if not secret:
                return False, "AI agent webhook signing secret is required"
            now_ts = int(event.get("ts") or time.time())
            payload = {
                "source": "argus",
                "alert_id": event.get("alert_id") or str(event.get("event") or "") + ":unknown",
                "rule_id": event.get("event"),
                "severity": sev,
                "title": title,
                "message": msg,
                "data": event.get("data") or {},
                "occurred_at": now_ts,
                "dashboard_url": (PUBLIC_BASE_URL + "/") if PUBLIC_BASE_URL else "/",
                "mcp_endpoint": (PUBLIC_BASE_URL + "/mcp") if PUBLIC_BASE_URL else "/mcp",
            }
            body_bytes = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            stamp = str(int(time.time()))
            sig = hmac.new(secret.encode("utf-8"), (stamp + ".").encode("utf-8") + body_bytes, hashlib.sha256).hexdigest()
            headers = {"Content-Type": "application/json", "User-Agent": "ARGUS/1.0",
                       "X-Argus-Timestamp": stamp, "X-Argus-Signature": "sha256=" + sig}
            code, body = _http_post(url, body_bytes, headers)
            if 200 <= code < 300:
                return True, None
            return False, "AI webhook HTTP %d %s" % (code, body[:160].decode("utf-8", "replace"))
        if cid == "ntfy":
            base = str(ch.get("url") or "https://ntfy.sh").rstrip("/")
            topic = str(ch.get("topic") or "").strip().strip("/")
            if not topic:
                return False, "ntfy topic is required"
            url = base + "/" + urllib.parse.quote(topic, safe="")
            headers = {"Title": title.encode("ascii", "replace").decode()[:250],
                       "Priority": {"critical": "5", "warning": "4", "info": "3"}.get(sev, "3"),
                       "Content-Type": "text/plain; charset=utf-8"}
            if ch.get("token"):
                headers["Authorization"] = "Bearer " + str(ch["token"])
            code, body = _http_post(url, msg.encode("utf-8"), headers)
            if 200 <= code < 300:
                return True, None
            return False, "ntfy HTTP %d %s" % (code, body[:160].decode("utf-8", "replace"))
        if cid == "webhook":
            url = str(ch.get("url") or "").strip()
            if not url:
                return False, "Webhook URL is required"
            payload = {"source": "argus", "event": event.get("event"), "severity": sev, "title": title,
                       "message": msg, "data": event.get("data") or {}, "timestamp": int(event.get("ts") or time.time())}
            headers = {"Content-Type": "application/json", "User-Agent": "ARGUS/1.0"}
            if ch.get("secret"):
                headers["X-Argus-Secret"] = str(ch["secret"])
            code, body = _http_post(url, json.dumps(payload).encode("utf-8"), headers)
            if 200 <= code < 300:
                return True, None
            return False, "Webhook HTTP %d %s" % (code, body[:160].decode("utf-8", "replace"))
        if cid == "smtp":
            host = str(ch.get("host") or "").strip()
            sender = str(ch.get("from") or "").strip()
            tos = [x.strip() for x in re.split(r"[,;]", str(ch.get("to") or "")) if x.strip()]
            if not host or not sender or not tos:
                return False, "SMTP host, from and to are required"
            try:
                port = int(ch.get("port") or 587)
            except Exception:
                return False, "SMTP port is invalid"
            em = EmailMessage()
            prefix = str(ch.get("subject_prefix") or "[ARGUS]").strip()
            em["Subject"] = (prefix + " " + title)[:240]
            em["From"] = sender
            em["To"] = ", ".join(tos)
            em.set_content(msg + "\n")
            sec = str(ch.get("security") or "starttls")
            ctx = ssl.create_default_context()
            if sec == "ssl":
                srv = smtplib.SMTP_SSL(host, port, timeout=15, context=ctx)
            else:
                srv = smtplib.SMTP(host, port, timeout=15)
            try:
                if sec == "starttls":
                    srv.starttls(context=ctx)
                if ch.get("username"):
                    srv.login(str(ch["username"]), str(ch.get("password") or ""))
                srv.send_message(em)
            finally:
                try:
                    srv.quit()
                except Exception:
                    pass
            return True, None
        if cid == "telegram":
            token = str(ch.get("bot_token") or "").strip()
            chat = str(ch.get("chat_id") or "").strip()
            if not token or not chat:
                return False, "Telegram bot token and chat ID are required"
            text = (title + "\n\n" + msg)[:4090]
            code, body = _http_post("https://api.telegram.org/bot" + token + "/sendMessage",
                                    json.dumps({"chat_id": chat, "text": text, "disable_web_page_preview": True}).encode("utf-8"),
                                    {"Content-Type": "application/json"})
            if 200 <= code < 300:
                try:
                    data = json.loads(body.decode("utf-8", "replace"))
                    if data.get("ok"):
                        return True, None
                    return False, str(data.get("description") or "Telegram rejected message")[:200]
                except Exception:
                    return True, None
            return False, "Telegram HTTP %d %s" % (code, body[:160].decode("utf-8", "replace"))
        return False, "unknown channel"
    except Exception as e:
        return False, str(e)[:240]


def _in_quiet(now, qh):
    try:
        t = datetime.fromtimestamp(int(now)).strftime("%H:%M")
        start = str(qh.get("start") or "22:00")
        end = str(qh.get("end") or "07:00")
        if start == end:
            return False
        if start < end:
            return start <= t < end
        return t >= start or t < end
    except Exception:
        return False


def fmt_int(n):
    try:
        return format(int(n or 0), ",")
    except Exception:
        return str(n)


def _deliver_event(cfgd, event, selected_channels=None, bypass_filters=False):
    chans = []
    custom = [c for c in (selected_channels or []) if c in CHANNEL_DEFS]
    if custom:
        for c in custom:
            cv = (cfgd.get("channels") or {}).get(c) or {}
            if cv.get("enabled"):
                chans.append(c)
    else:
        chans = [c for c, v in (cfgd.get("channels") or {}).items() if isinstance(v, dict) and v.get("enabled")]
    if not chans:
        return 0
    quiet = bool((cfgd.get("quiet_hours") or {}).get("enabled")) and _in_quiet(event.get("ts") or time.time(), cfgd.get("quiet_hours") or {})
    delivered = 0
    for cid in chans:
        ch = cfgd["channels"][cid]
        minsev = SEV_RANK.get(ch.get("min_severity", "warning"), 1)
        if not bypass_filters and SEV_RANK.get(event.get("severity", "warning"), 1) < minsev:
            continue
        if quiet and not bypass_filters and event.get("severity") != "critical":
            _alert_log(event.get("ts") or time.time(), event.get("event"), event.get("severity"), event.get("title"),
                       event.get("message"), cid, "suppressed", "quiet hours")
            continue
        ok, err = _send_channel(cid, ch, event)
        if err:
            err = _redact_secrets(ch, err)
        _alert_log(event.get("ts") or time.time(), event.get("event"), event.get("severity"), event.get("title"),
                   event.get("message"), cid, "sent" if ok else "failed", err)
        if ok:
            delivered += 1
    return delivered


def notify_test_channel(cid, draft=None):
    if cid not in CHANNEL_DEFS:
        return False, "unknown channel"
    cur = load_notify()
    if draft is not None:
        merged, err = _notify_merge(cur, {"channels": {cid: draft}})
        if err:
            return False, err
        ch = merged["channels"][cid]
    else:
        ch = cur["channels"][cid]
    ev = {"event": "test", "severity": "info", "title": "ARGUS test notification",
          "message": "This is a test notification from ARGUS.", "data": {"test": True}, "ts": int(time.time())}
    ok, err = _send_channel(cid, ch, ev)
    if err:
        err = _redact_secrets(ch, err)
    _alert_log(time.time(), "test", "info", ev["title"], ev["message"], cid, "sent" if ok else "failed", err)
    return ok, err or "sent"


def emit_alert(rule_id, entity, title, message, data=None, now=None, cfgd=None):
    now = int(now or time.time())
    cfgd = cfgd or load_notify()
    r = (cfgd.get("rules") or {}).get(rule_id) or {}
    if not r.get("enabled", False):
        return 0
    key = rule_id + ":" + str(entity)
    if not _alert_allowed(key, int(r.get("cooldown_min") or 60), now):
        return 0
    _notify_state_set(key, now, json.dumps(data or {}))
    ev = {"event": rule_id, "alert_id": key, "severity": r.get("severity", "warning"), "title": title[:240],
          "message": message[:4000], "data": data or {}, "ts": now}
    return _deliver_event(cfgd, ev, selected_channels=r.get("channels") or [])


def _digest_due(cfgd, now, dt=None):
    dg = cfgd.get("digest") or {}
    if not dg.get("enabled"):
        return False, None
    dt = dt or datetime.fromtimestamp(int(now))
    try:
        hh, mm = [int(x) for x in str(dg.get("time") or "08:00").split(":")]
    except Exception:
        hh, mm = 8, 0
    target = dt.replace(hour=hh, minute=mm, second=0, microsecond=0)
    freq = dg.get("frequency", "daily")
    if freq == "weekly":
        wd = int(dg.get("weekday") or 0)
        target = target - timedelta(days=(dt.weekday() - wd) % 7)
    if dt < target:
        return False, None
    key = "digest:" + freq
    st = _notify_state_get(key)
    if st and int(st.get("last_sent") or 0) >= int(target.timestamp()):
        return False, key
    return True, key


def _build_digest(now, days):
    since = int(now) - days * DAY
    con = _store.con
    counts = {1: 0, 2: 0, 3: 0, 4: 0, 5: 0}
    for k, c in con.execute("SELECT kind, count(*) FROM events WHERE ts >= ? GROUP BY kind", (since,)).fetchall():
        counts[int(k)] = int(c or 0)
    total = sum(counts.values())
    top = con.execute("SELECT src, count(*) c FROM events WHERE kind=1 AND ts >= ? GROUP BY src ORDER BY c DESC LIMIT 5",
                      (since,)).fetchall()
    top_lines = []
    for src, c in top:
        ip = ip2str(src)
        cc = country_for_int(src) or "-"
        top_lines.append("%s (%s): %s" % (ip, cc, fmt_int(c)))
    ob = con.execute("SELECT count(*) FROM events WHERE kind=2 AND ts >= ?", (since,)).fetchone()[0]
    newc = con.execute("SELECT count(*) FROM router_clients WHERE seed=0 AND first_seen >= ?", (since,)).fetchone()[0]
    ai = con.execute("SELECT count(*) FROM aiprot_events WHERE ts >= ?", (since,)).fetchone()[0]
    badf = con.execute("SELECT count(*) FROM skynet_feeds WHERE enabled=1 AND state IN ('failed','cached')").fetchone()[0]
    badc = con.execute("SELECT count(*) FROM skynet_countries WHERE state IN ('failed','cached')").fetchone()[0]
    upd = skynet_update_info()
    freq = "daily" if days == 1 else "weekly"
    lines = ["ARGUS %s digest" % freq, "Window: last %d day%s" % (days, "" if days == 1 else "s"),
             "Events: %s (inbound %s, outbound %s, invalid %s, IoT %s, firewall/list %s)" % (
                 fmt_int(total), fmt_int(counts[1]), fmt_int(counts[2]), fmt_int(counts[3]), fmt_int(counts[4]), fmt_int(counts[5])),
             "Outbound blocks: %s" % fmt_int(ob), "New clients: %s" % fmt_int(newc),
             "AiProtection events: %s" % fmt_int(ai),
             "Feeds/country zones needing attention: %s / %s" % (fmt_int(badf), fmt_int(badc))]
    if top_lines:
        lines.append("Top inbound sources: " + "; ".join(top_lines))
    if upd.get("update_available"):
        lines.append("Skynet update available: %s -> %s" % (upd.get("installed") or "?", upd.get("latest") or "?"))
    return "\n".join(lines)


def _maybe_send_digest(cfgd, now):
    due, key = _digest_due(cfgd, now)
    if not due or not key:
        return
    dg = cfgd.get("digest") or {}
    days = 7 if dg.get("frequency") == "weekly" else 1
    msg = _build_digest(now, days)
    ev = {"event": "digest", "severity": "info", "title": "ARGUS %s digest" % dg.get("frequency", "daily"),
          "message": msg, "data": {"days": days}, "ts": int(now)}
    selected = dg.get("channels") or []
    targets = selected or list(CHANNEL_DEFS.keys())
    if not any((cfgd.get("channels") or {}).get(c, {}).get("enabled") for c in targets if c in CHANNEL_DEFS):
        return
    _deliver_event(cfgd, ev, selected_channels=selected, bypass_filters=True)
    _notify_state_set(key, now, "digest")


def evaluate_alerts(now=None):
    if _store is None:
        return
    now = int(now or time.time())
    con = _store.con
    try:
        cfgd = load_notify()
    except Exception:
        return
    rules = cfgd.get("rules") or {}
    def rconf(rid):
        return rules.get(rid) or _rule_defaults(RULE_BY_ID.get(rid, {"params": []}))
    def r_int(rid, key, default):
        try:
            return int(rconf(rid).get(key, default))
        except Exception:
            return default

    mode = cfg().get("connection_mode", "pull")
    if mode == "pull":
        try:
            st = json.load(open(STATUS)) if os.path.exists(STATUS) else {}
        except Exception:
            st = {}
        if not st.get("ok"):
            last = int(st.get("last_success") or 0)
            attempt = int(st.get("last_attempt") or 0)
            ref = last or attempt
            if ref and now - ref >= r_int("collector_unreachable", "minutes", 10) * 60:
                emit_alert("collector_unreachable", "collector", "ARGUS cannot reach the router",
                           "No successful SSH sync for %s+ minutes. %s" % (r_int("collector_unreachable", "minutes", 10),
                           st.get("error") or "Check router SSH, firewall and ARGUS logs."),
                           {"error": st.get("error"), "last_success": last}, now, cfgd)
    else:
        try:
            pst = read_push_status()
        except Exception:
            pst = {}
        last = int(pst.get("last_processed") or 0)
        if last and now - last >= r_int("push_stale", "minutes", 10) * 60:
            emit_alert("push_stale", "push", "Push agent is stale",
                       "No push from the router for %s+ minutes. Check the push agent on the router." % r_int("push_stale", "minutes", 10),
                       {"last_processed": last, "error": pst.get("last_error")}, now, cfgd)
    try:
        # outbound blocks
        w = r_int("outbound_block", "window_min", 15) * 60
        mh = r_int("outbound_block", "min_hits", 1)
        since = now - w
        for src, c, _ in con.execute("SELECT src, count(*) c, max(ts) FROM events WHERE kind=2 AND ts >= ? GROUP BY src HAVING c >= ? ORDER BY c DESC LIMIT 20", (since, mh)).fetchall():
            ip = ip2str(src)
            row = con.execute("SELECT name, ip, mac FROM router_clients WHERE ip = ? LIMIT 1", (ip,)).fetchone()
            label = (row[0] or row[1] or ip) if row else ip
            emit_alert("outbound_block", str(src), "Outbound block from %s" % label,
                       "%s (%s): %s outbound block(s) in the last %s minutes." % (label, ip, fmt_int(c), r_int("outbound_block", "window_min", 15)),
                       {"src": ip, "count": int(c)}, now, cfgd)
        # port scans
        w = r_int("port_scan", "window_min", 10) * 60
        mp = r_int("port_scan", "min_ports", 50)
        since = now - w
        for src, ports in con.execute("SELECT src, count(DISTINCT dport) FROM events WHERE kind=1 AND ts >= ? AND dport IS NOT NULL GROUP BY src HAVING count(DISTINCT dport) >= ? ORDER BY count(DISTINCT dport) DESC LIMIT 10", (since, mp)).fetchall():
            ip = ip2str(src)
            emit_alert("port_scan", str(src), "Port scan from %s" % ip,
                       "%s probed %s distinct destination ports in the last %s minutes." % (ip, fmt_int(ports), r_int("port_scan", "window_min", 10)),
                       {"src": ip, "ports": int(ports)}, now, cfgd)
        # attack spike
        w = r_int("attack_spike", "window_min", 10) * 60
        mh = r_int("attack_spike", "min_hits", 500)
        since = now - w
        n = con.execute("SELECT count(*) FROM events WHERE kind=1 AND ts >= ?", (since,)).fetchone()[0]
        if n >= mh:
            top = con.execute("SELECT src, count(*) c FROM events WHERE kind=1 AND ts >= ? GROUP BY src ORDER BY c DESC LIMIT 1", (since,)).fetchone()
            extra = ""
            if top:
                extra = " Top source: %s (%s hits)." % (ip2str(top[0]), fmt_int(top[1]))
            emit_alert("attack_spike", "window", "Inbound attack spike: %s blocks" % fmt_int(n),
                       "%s inbound blocks in the last %s minutes.%s" % (fmt_int(n), r_int("attack_spike", "window_min", 10), extra),
                       {"count": int(n)}, now, cfgd)
        # new clients
        w = r_int("new_client", "window_min", 15) * 60
        since = now - w
        for mac, name, ip, hostname, conn, first in con.execute("SELECT mac,name,ip,hostname,conn,first_seen FROM router_clients WHERE seed=0 AND first_seen >= ? ORDER BY first_seen DESC LIMIT 20", (since,)).fetchall():
            label = name or hostname or ip or mac
            emit_alert("new_client", str(mac), "New client joined: %s" % label,
                       "%s (%s, %s) joined the network." % (label, mac, ip or "no IP"), {"mac": mac, "ip": ip}, now, cfgd)
        # AiProtection
        w = r_int("aiprotection_event", "window_min", 10) * 60
        since = now - w
        for typ, dst, mac, c in con.execute("SELECT type, dst, mac, count(*) c FROM aiprot_events WHERE ts >= ? GROUP BY type, dst, mac ORDER BY c DESC LIMIT 10", (since,)).fetchall():
            label = AI_TYPES.get(int(typ or 0), "AiProtection")
            target = dst or mac or "unknown target"
            emit_alert("aiprotection_event", "%s:%s:%s" % (typ, dst, mac), "AiProtection: %s" % label,
                       "%s event on %s (%s occurrence(s) in the last %s minutes)." % (label, target, fmt_int(c), r_int("aiprotection_event", "window_min", 10)),
                       {"type": typ, "dst": dst, "mac": mac, "count": int(c)}, now, cfgd)
        # Tailnet offline tracking
        try:
            td = tailnet_presence()
        except Exception:
            td = {}
        if td.get("available"):
            for d in _tailnet_all(td):
                k = d.get("dns_name") or d.get("ip") or d.get("hostname") or ""
                if not k:
                    continue
                on = bool(d.get("online"))
                prev = _notify_state_get("state:tailnet_online:" + k)
                if prev and prev.get("last_value") == "1" and not on:
                    emit_alert("tailnet_offline", k, "Tailscale node offline: %s" % (d.get("hostname") or k),
                               "%s (%s) went offline." % (d.get("hostname") or k, d.get("ip") or "no IP"),
                               {"hostname": d.get("hostname"), "ip": d.get("ip"), "dns_name": d.get("dns_name")}, now, cfgd)
                _notify_state_set("state:tailnet_online:" + k, now, "1" if on else "0")
        # WAN exposure changes
        try:
            sh = shodan_info()
            res = sh.get("result") or {}
            if sh.get("enabled") and res.get("status") == "indexed":
                ports = sorted(set(int(x) for x in (res.get("ports") or [])))
                vulns = sorted(set(str(x) for x in (res.get("vulns") or [])))
                pp = _notify_state_get("state:wan_ports")
                pv = _notify_state_get("state:wan_vulns")
                if pp is not None:
                    oldp = set(json.loads(pp.get("last_value") or "[]")) if pp.get("last_value") else set()
                    oldv = set(json.loads(pv.get("last_value") or "[]")) if pv and pv.get("last_value") else set()
                    newp = [p for p in ports if p not in oldp]
                    newv = [v for v in vulns if v not in oldv]
                    if newp or newv:
                        bits = []
                        if newp:
                            bits.append("new ports: " + ", ".join(str(p) for p in newp[:20]))
                        if newv:
                            bits.append("new CVEs: " + ", ".join(newv[:20]))
                        emit_alert("wan_exposure_change", "exposure", "WAN exposure changed",
                                   "Shodan InternetDB reports " + "; ".join(bits) + ".",
                                   {"ports": newp, "vulns": newv}, now, cfgd)
                _notify_state_set("state:wan_ports", now, json.dumps(ports))
                _notify_state_set("state:wan_vulns", now, json.dumps(vulns))
        except Exception:
            pass
        # Skynet update available
        try:
            upd = skynet_update_info()
            if upd.get("update_available") and upd.get("latest"):
                emit_alert("skynet_update", str(upd.get("latest")), "Skynet update available",
                           "Skynet %s is installed; %s is available." % (upd.get("installed") or "?", upd.get("latest")),
                           {"installed": upd.get("installed"), "latest": upd.get("latest")}, now, cfgd)
        except Exception:
            pass
        # Aggregate software updates across all configured products
        try:
            products = []
            au = argus_update_info()
            if au.get("enabled") and au.get("update_available") and au.get("latest"):
                products.append({"id": "argus", "name": "ARGUS", "current": au.get("current") or APP_VERSION,
                                 "latest": au.get("latest"), "url": au.get("url") or ""})
            su = skynet_update_info()
            if su.get("enabled") and su.get("update_available") and su.get("latest"):
                products.append({"id": "skynet", "name": "Skynet", "current": su.get("installed") or "",
                                 "latest": su.get("latest"), "url": su.get("url") or ""})
            tu = tailmon_update_info()
            if tu.get("enabled") and tu.get("update_available") and tu.get("latest"):
                products.append({"id": "tailmon", "name": "TAILMON", "current": tu.get("installed") or "",
                                 "latest": tu.get("latest"), "url": tu.get("url") or ""})
            mu = merlin_update_info()
            if mu.get("enabled") and mu.get("update_available") and mu.get("latest"):
                products.append({"id": "merlin", "name": "Asuswrt-Merlin", "current": mu.get("installed") or "",
                                 "latest": mu.get("latest"), "url": mu.get("url") or ""})
            du = dns_service.project_update_info(DATA)
            if du.get("enabled") and du.get("update_available") and du.get("latest"):
                products.append({"id": du.get("id") or "dns", "name": du.get("name") or "DNS filtering",
                                 "current": du.get("current") or "", "latest": du.get("latest"), "url": du.get("url") or ""})
            cu = crowdsec_update_info()
            if cu.get("enabled") and cu.get("update_available") and cu.get("latest"):
                products.append({"id": "crowdsec", "name": "CrowdSec", "current": cu.get("installed") or "",
                                 "latest": cu.get("latest"), "url": cu.get("url") or ""})
            if products:
                key = ",".join("%s:%s" % (p["id"], p["latest"]) for p in products)
                bits = ["%s %s → %s" % (p["name"], p["current"] or "?", p["latest"]) for p in products]
                title = "Software update available" if len(products) == 1 else "Software updates available (%d)" % len(products)
                emit_alert("software_updates", key, title,
                           "Updates are available for: " + "; ".join(bits) + ". Open the Update tab for release links.",
                           {"products": products}, now, cfgd)
        except Exception:
            pass
        # unhealthy feeds / country zones
        try:
            for name, state, entries in con.execute("SELECT name,state,entries FROM skynet_feeds WHERE enabled=1 AND state IN ('failed','cached') LIMIT 40").fetchall():
                emit_alert("feed_unhealthy", "feed:" + str(name), "Skynet feed %s: %s" % (state, name),
                           "Feed %s is %s (%s entries)." % (name, state, entries if entries is not None else "?"),
                           {"kind": "feed", "name": name, "state": state, "entries": entries}, now, cfgd)
            for code, state, entries in con.execute("SELECT code,state,entries FROM skynet_countries WHERE state IN ('failed','cached') LIMIT 40").fetchall():
                emit_alert("feed_unhealthy", "country:" + str(code), "Skynet country %s: %s" % (state, code),
                           "Country zone %s is %s (%s entries)." % (code, state, entries if entries is not None else "?"),
                           {"kind": "country", "code": code, "state": state, "entries": entries}, now, cfgd)
        except Exception:
            pass
        # router auth failures
        w = r_int("router_login_failures", "window_min", 10) * 60
        mh = r_int("router_login_failures", "min_hits", 5)
        since = now - w
        n = con.execute("SELECT count(*) FROM router_events WHERE category='auth' AND ts >= ? AND (lower(message) LIKE '%fail%' OR lower(message) LIKE '%invalid%' OR lower(message) LIKE '%denied%' OR lower(message) LIKE '%incorrect%')", (since,)).fetchone()[0]
        if n >= mh:
            emit_alert("router_login_failures", "auth", "Router login failures: %s" % fmt_int(n),
                       "%s failed/denied auth event(s) in router syslog in the last %s minutes." % (fmt_int(n), r_int("router_login_failures", "window_min", 10)),
                       {"count": int(n)}, now, cfgd)
        # router config / system changes (baseline then only new max ts)
        try:
            w = r_int("router_config_change", "window_min", 5) * 60
            since = now - w
            row = con.execute("SELECT max(ts), message FROM router_events WHERE category='system' AND ts >= ? AND (lower(message) LIKE '%upgrade%' OR lower(message) LIKE '%reboot%' OR lower(message) LIKE '%rc_service%' OR lower(message) LIKE '%restart%')", (since,)).fetchone()
            if row and row[0]:
                mx, msg = int(row[0]), row[1] or ""
                prev = _notify_state_get("state:router_config_ts")
                if prev is None:
                    _notify_state_set("state:router_config_ts", now, str(mx))
                elif mx > int(prev.get("last_value") or 0):
                    emit_alert("router_config_change", str(mx), "Router configuration change",
                               "Router syslog reports: %s" % msg[:400], {"ts": mx, "message": msg[:1000]}, now, cfgd)
                    _notify_state_set("state:router_config_ts", now, str(mx))
        except Exception:
            pass
        # digest
        try:
            _maybe_send_digest(cfgd, now)
        except Exception as e:
            log_exc("digest", e)
    except Exception as e:
        log_exc("alerts", e)
    try:
        con.execute("DELETE FROM alert_log WHERE ts < ?", (now - 90 * DAY,))
        con.commit()
    except Exception:
        pass


def collect_loop():
    global _lists_at, _country_db_at, _store, SKYNET_DIR
    os.makedirs(DATA, exist_ok=True)
    load_config()
    load_country_db()
    if os.path.isfile(COUNTRY_DB):
        _country_db_at = os.path.getmtime(COUNTRY_DB)
    elif not DEMO:
        try:
            pull_country_db()
        except Exception:
            pass
    _store = Store(STORE_PATH, cfg()["retention_days"])
    _store.country_hook = country_for_int
    try:
        # Skynet v9 reports ban counters in syslog; parse what router_events
        # already holds so the Activity growth chart is not empty after upgrade.
        _store.backfill_ban_counters()
    except Exception:
        pass
    if os.path.isdir(LISTS_DIR):
        try:
            load_matcher()
            load_aiprotect()
        except Exception:
            pass
    if DEMO:
        while True:
            try:
                atomic_write(STATUS, json.dumps({"ok": True, "last_attempt": int(time.time()),
                                                  "last_success": int(time.time()), "error": None}).encode())
            except Exception:
                pass
            _wake.wait(300)
            _wake.clear()
        return

    while True:
        started = time.time()
        status = {"ok": False, "last_attempt": int(started), "last_success": None, "error": None}
        if _country_db is not None and time.time() - _country_db_at >= COUNTRY_DB_INTERVAL:
            try:
                pull_country_db()
            except Exception:
                _country_db_at = time.time()  # retry next week, keep the old index
        _store.retention_days = cfg()["retention_days"]
        if cfg().get("connection_mode", "pull") == "push":
            # push mode: no SSH — apply whatever the router's push agent has sent us
            try:
                res = process_push_inbox()
                process_push_tailnet()
                pst = read_push_status()
                if res.get("bundles"):
                    pst["last_processed"] = int(time.time())
                    pst["last_rows"] = int(res.get("rows", 0))
                    pst["last_error"] = None
                    atomic_write(PUSH_STATUS, json.dumps(pst).encode())
                    try:
                        os.remove(PUSH_ARM)
                    except Exception:
                        pass
                    with _ov_lock:
                        _ov_cache.clear()
                if _store and cfg().get("auto_cleanup", True):
                    _store.prune()
                last = pst.get("last_processed")
                if last and time.time() - last <= 300:
                    status.update(ok=True, last_success=int(last))
                elif last:
                    status.update(last_success=int(last), error="no push from the router in the last 5 minutes — check the push agent on the router")
                elif pst.get("last_error"):
                    status["error"] = pst["last_error"]
                else:
                    status["error"] = "waiting for the first push — install the push command from the Setup tab"
            except Exception as e:
                status["error"] = str(e)[:300]
                log_exc("push mode", e)
            try:
                maybe_shodan_check()
            except Exception:
                pass
            try:
                maybe_skynet_update_check()
                maybe_tailmon_update_check()
                maybe_merlin_update_check()
                maybe_crowdsec_update_check()
            except Exception:
                pass
            try:
                maybe_argus_update_check()
            except Exception:
                pass
            collect_router_extras(status)
            try:
                atomic_write(STATUS, json.dumps(status).encode())
            except Exception:
                pass
            try:
                evaluate_alerts()
            except Exception as e:
                log_exc("alerts", e)
            _wake.wait(10)
            _wake.clear()
            continue
        if SKYNET_DIR and time.time() - _lists_at >= cfg()["lists_interval"]:
            try:
                pull_lists()
                _lists_at = time.time()
            except Exception as e:
                status["lists_error"] = str(e)[:200]
                log_exc("pull lists", e)
                _lists_at = time.time() - cfg()["lists_interval"] + 60  # retry in 60 s (e.g. Skynet folder not known yet)
        try:
            rinfo = ssh_bytes(router_info_cmd(), timeout=25).decode("utf-8", "replace")
            skdir, router = parse_router_info(rinfo)
            if skdir and _safe_skynet_dir(skdir) and skdir != SKYNET_DIR:
                SKYNET_DIR = skdir
                with _ov_lock:
                    _ov_cache.clear()
            atomic_write(ROUTER_JSON, json.dumps(router).encode())
        except Exception as e:
            status["router_error"] = str(e)[:200]
            log_exc("router info", e)
        try:
            raw = ssh_bytes(snapshot_cmd())
            if not raw.startswith(b"SQLite format 3\x00"):
                raise RuntimeError("snapshot is not a SQLite database")
            atomic_write(DB_PATH, raw)
            dev = ssh_bytes(devices_cmd(), timeout=30)
            atomic_write(DEV_PATH, dev)
            _, settings_text = parse_devices_text(dev.decode("utf-8", "replace"))
            snap = sqlite3.connect("file:" + DB_PATH + "?mode=ro", uri=True)
            try:
                _store.sync(snap, settings_text=settings_text, now=int(time.time()))
                mx = snap.execute("SELECT max(ts) FROM events").fetchone()[0]
            finally:
                snap.close()
            if settings_text:
                try:
                    svars = parse_settings_js(settings_text)
                    if svars:
                        _store.sync_settings_tables(svars, int(time.time()))
                except Exception as e:
                    status["settings_error"] = str(e)[:200]
                    log_exc("settings sync", e)
            if mx:
                _store.set_meta("source_max_ts", int(mx))
                _store.rebuild_days(int(mx))
            if cfg().get("auto_cleanup", True):
                _store.prune()
            _store.con.commit()
            status.update(ok=True, last_success=int(time.time()))
            with _ov_lock:
                _ov_cache.clear()  # new snapshot landed: drop cached range summaries
        except Exception as e:  # keep serving the store; the page shows a stale banner
            status["error"] = str(e)[:300]
            log_exc("collector sync", e)
            try:
                if os.path.exists(STATUS):
                    old = json.load(open(STATUS))
                    status["last_success"] = old.get("last_success")
            except Exception:
                pass
        try:
            maybe_shodan_check()
        except Exception:
            pass
        try:
            maybe_skynet_update_check()
            maybe_tailmon_update_check()
            maybe_merlin_update_check()
            maybe_crowdsec_update_check()
        except Exception:
            pass
        try:
            maybe_argus_update_check()
        except Exception:
            pass
        collect_router_extras(status)
        try:
            atomic_write(STATUS, json.dumps(status).encode())
        except Exception:
            pass
        try:
            evaluate_alerts()
        except Exception as e:
            log_exc("alerts", e)
        _wake.wait(max(5, cfg()["pull_interval"] - (time.time() - started)))
        _wake.clear()


# ---------------------------------------------------------------- overview / ranges
def _totals(rows):
    t = dict(EMPTY_TOTALS)
    for kind, hits in rows:
        k = KIND_KEYS.get(kind)
        if k:
            t[k] += int(hits or 0)
    return t


def _series_buckets(rows, start, end, bucket):
    nb = max(1, (end - start + bucket - 1) // bucket)
    out = [dict(t=start + i * bucket, **EMPTY_TOTALS) for i in range(nb)]
    for t, kind, hits in rows:
        k = KIND_KEYS.get(kind)
        if not k:
            continue
        i = int((t - start) // bucket)
        if 0 <= i < nb:
            out[i][k] += int(hits or 0)
    return out


def _name_for(ip, names):
    return names.get(ip) or ip


def build_overview(from_ts, to_ts):
    store = _store
    if store is None or not os.path.isfile(STORE_PATH):
        return {"error": "store not ready"}
    now = int(time.time())
    con = store.reader()
    try:
        _sm = con.execute("SELECT value FROM meta WHERE key='source_max_ts'").fetchone()
        source_max = int(_sm[0]) if _sm else 0
        hours_from = con.execute("SELECT min(hour) FROM hours").fetchone()[0]
        detail_from = con.execute("SELECT min(ts) FROM events").fetchone()[0]
        detail_to = con.execute("SELECT max(ts) FROM events").fetchone()[0]

        if to_ts is None:
            to_ts = source_max or now
        if from_ts is None:
            from_ts = to_ts - DAY
        to_ts = int(min(to_ts, source_max or to_ts))
        from_ts = int(from_ts)
        if from_ts >= to_ts:
            from_ts = to_ts - DAY
        span = to_ts - from_ts
        # event detail only when the whole window sits inside the period we captured events for;
        # otherwise daily rollups (hours-based totals cover before that)
        has_detail = detail_from is not None and from_ts >= int(detail_from)
        mode = "detail" if (span <= 7 * DAY and has_detail) else "rollup"
        if mode == "rollup":
            from_ts = day_floor(from_ts)
            to_ts = day_floor(to_ts) + DAY
            span = to_ts - from_ts

        names = load_device_names()

        if mode == "detail":
            totals = _totals(con.execute(
                "SELECT kind, count(*) FROM events WHERE ts >= ? AND ts < ? GROUP BY kind", (from_ts, to_ts)
            ).fetchall())
            events_count = int(sum(totals.values()))
            bucket = 3600 if span <= 2 * DAY else 21600
            rows = con.execute(
                "SELECT ((ts - ?) / ?) * ? + ? AS b, kind, count(*) FROM events WHERE ts >= ? AND ts < ? GROUP BY b, kind",
                (from_ts, bucket, bucket, from_ts, from_ts, to_ts),
            ).fetchall()
            series = _series_buckets([(r[0], r[1], r[2]) for r in rows], from_ts, to_ts, bucket)
            series_granularity = bucket

            # country map: inbound only (kind 1)
            agg = {}
            for src, c in con.execute(
                "SELECT src, count(*) FROM events WHERE kind = 1 AND ts >= ? AND ts < ? GROUP BY src",
                (from_ts, to_ts),
            ):
                cc = country_for_int(src) or "??"
                rec = agg.setdefault(cc, [0, 0])
                rec[0] += c
                rec[1] += 1
            country_hits = sorted(
                ({"cc": cc, "hits": v[0], "ips": v[1]} for cc, v in agg.items()),
                key=lambda r: r["hits"], reverse=True,
            )

            top_inbound = []
            for src, hits, last in con.execute(
                "SELECT src, count(*) c, max(ts) FROM events WHERE kind = 1 AND ts >= ? AND ts < ? "
                "GROUP BY src ORDER BY c DESC LIMIT 12", (from_ts, to_ts),
            ):
                best = con.execute(
                    "SELECT dport FROM events WHERE kind = 1 AND src = ? AND ts >= ? AND ts < ? "
                    "GROUP BY dport ORDER BY count(*) DESC LIMIT 1", (src, from_ts, to_ts),
                ).fetchone()
                ip = ip2str(src)
                top_inbound.append({
                    "ip": ip, "hits": hits, "last": last,
                    "port": best[0] if best and best[0] is not None else None,
                    "country": country_for_int(src),
                    "filters": filters_for_int(src),
                })

            top_ports = [
                {"port": dport, "hits": c}
                for dport, c in con.execute(
                    "SELECT dport, count(*) c FROM events WHERE kind = 1 AND ts >= ? AND ts < ? "
                    "GROUP BY dport ORDER BY c DESC LIMIT 12", (from_ts, to_ts),
                )
            ]
            top_list = []
            for src, c in con.execute(
                "SELECT src, count(*) c FROM events WHERE kind = 5 AND ts >= ? AND ts < ? "
                "GROUP BY src ORDER BY c DESC LIMIT 8", (from_ts, to_ts),
            ):
                top_list.append({"ip": ip2str(src), "hits": c, "country": country_for_int(src)})
            devices = [
                {"ip": ip2str(src), "name": _name_for(ip2str(src), names), "hits": c}
                for src, c in con.execute(
                    "SELECT src, count(*) c FROM events WHERE kind = 2 AND ts >= ? AND ts < ? "
                    "GROUP BY src ORDER BY c DESC LIMIT 15", (from_ts, to_ts),
                )
            ]
            recent_in = [
                {"ts": ts, "src": ip2str(src), "dport": dport, "proto": proto, "country": country_for_int(src)}
                for ts, src, dport, proto in con.execute(
                    "SELECT ts, src, dport, proto FROM events WHERE kind = 1 AND ts >= ? AND ts < ? "
                    "ORDER BY ts DESC, id DESC LIMIT 30", (from_ts, to_ts),
                )
            ]
            recent_out = [
                {"ts": ts, "src": ip2str(src), "dst": ip2str(dst), "dport": dport, "proto": proto,
                 "src_country": country_for_int(src), "dst_country": country_for_int(dst)}
                for ts, src, dst, dport, proto in con.execute(
                    "SELECT ts, src, dst, dport, proto FROM events WHERE kind = 2 AND ts >= ? AND ts < ? "
                    "ORDER BY ts DESC, id DESC LIMIT 25", (from_ts, to_ts),
                )
            ]
        else:
            # ---- rollup mode: UTC-day aligned, from days / days_* tables ----
            totals = _totals(con.execute(
                "SELECT kind, sum(hits) FROM days WHERE day >= ? AND day < ? GROUP BY kind", (from_ts, to_ts)
            ).fetchall())
            events_count = int(sum(totals.values()))
            rows = con.execute(
                "SELECT day, kind, sum(hits) FROM days WHERE day >= ? AND day < ? GROUP BY day, kind",
                (from_ts, to_ts),
            ).fetchall()
            series = _series_buckets([(r[0], r[1], r[2]) for r in rows], from_ts, to_ts, DAY)
            series_granularity = DAY

            country_hits = [
                {"cc": cc, "hits": int(h), "ips": None}
                for cc, h in con.execute(
                    "SELECT cc, sum(hits) FROM days_country WHERE kind = 1 AND day >= ? AND day < ? "
                    "GROUP BY cc ORDER BY 2 DESC", (from_ts, to_ts),
                )
            ]

            top_inbound = []
            for src, hits in con.execute(
                "SELECT src, sum(hits) c FROM days_src WHERE kind = 1 AND day >= ? AND day < ? "
                "GROUP BY src ORDER BY c DESC LIMIT 12", (from_ts, to_ts),
            ):
                last = con.execute(
                    "SELECT max(ts) FROM events WHERE kind = 1 AND src = ? AND ts >= ? AND ts < ?",
                    (src, from_ts, to_ts),
                ).fetchone()[0]
                best = con.execute(
                    "SELECT dport FROM events WHERE kind = 1 AND src = ? AND ts >= ? AND ts < ? "
                    "GROUP BY dport ORDER BY count(*) DESC LIMIT 1", (src, from_ts, to_ts),
                ).fetchone()
                ip = ip2str(src)
                top_inbound.append({
                    "ip": ip, "hits": int(hits), "last": last,
                    "port": best[0] if best and best[0] is not None else None,
                    "country": country_for_int(src),
                    "filters": filters_for_int(src),
                })

            top_ports = []
            for dport, c in con.execute(
                "SELECT dport, sum(hits) c FROM days_port WHERE kind = 1 AND day >= ? AND day < ? "
                "GROUP BY dport ORDER BY c DESC LIMIT 12", (from_ts, to_ts),
            ):
                top_ports.append({"port": None if dport < 0 else dport, "hits": int(c)})

            top_list = []
            for src, c in con.execute(
                "SELECT src, sum(hits) c FROM days_src WHERE kind = 5 AND day >= ? AND day < ? "
                "GROUP BY src ORDER BY c DESC LIMIT 8", (from_ts, to_ts),
            ):
                top_list.append({"ip": ip2str(src), "hits": int(c), "country": country_for_int(src)})

            devices = [
                {"ip": ip2str(src), "name": _name_for(ip2str(src), names), "hits": int(c)}
                for src, c in con.execute(
                    "SELECT src, sum(hits) c FROM days_src WHERE kind = 2 AND day >= ? AND day < ? "
                    "GROUP BY src ORDER BY c DESC LIMIT 15", (from_ts, to_ts),
                )
            ]
            recent_in = [
                {"ts": ts, "src": ip2str(src), "dport": dport, "proto": proto, "country": country_for_int(src)}
                for ts, src, dport, proto in con.execute(
                    "SELECT ts, src, dport, proto FROM events WHERE kind = 1 AND ts >= ? AND ts < ? "
                    "ORDER BY ts DESC, id DESC LIMIT 30", (from_ts, to_ts),
                )
            ]
            recent_out = [
                {"ts": ts, "src": ip2str(src), "dst": ip2str(dst), "dport": dport, "proto": proto,
                 "src_country": country_for_int(src), "dst_country": country_for_int(dst)}
                for ts, src, dst, dport, proto in con.execute(
                    "SELECT ts, src, dst, dport, proto FROM events WHERE kind = 2 AND ts >= ? AND ts < ? "
                    "ORDER BY ts DESC, id DESC LIMIT 25", (from_ts, to_ts),
                )
            ]

        return {
            "generated_at": now,
            "source_max_ts": source_max,
            "from": from_ts,
            "to": to_ts,
            "mode": mode,
            "span": span,
            "series_granularity": series_granularity,
            "hours_from": hours_from,
            "detail_from": detail_from,
            "detail_to": detail_to,
            "retention_days": store.retention_days,
            "auto_cleanup": cfg().get("auto_cleanup", True),
            "connection_mode": cfg().get("connection_mode", "pull"),
            "totals": totals,
            "events_count": events_count,
            "series": series,
            "country_hits": country_hits,
            "top_inbound": top_inbound,
            "top_ports": top_ports,
            "top_list": top_list,
            "devices": devices,
            "recent_in": recent_in,
            "recent_out": recent_out,
            "lists_at": (_matcher or {}).get("at"),
        }
    finally:
        con.close()


def get_overview(from_ts, to_ts):
    """Cached build_overview; short windows ~25 s, long windows on a 5-min grid."""
    now = time.time()
    span = (to_ts or 0) - (from_ts or 0)
    if from_ts and to_ts and span > 7 * DAY:
        key = ("r", from_ts // 300, to_ts // 300)
        ttl = 120
    else:
        key = ("d", from_ts, to_ts)
        ttl = 25
    with _ov_lock:
        hit = _ov_cache.get(key)
        if hit and now - hit[0] < ttl:
            return hit[1]
    payload = build_overview(from_ts, to_ts)
    if os.path.exists(STATUS):
        try:
            payload["status"] = json.load(open(STATUS))
        except Exception:
            pass
    if os.path.exists(ROUTER_JSON):
        try:
            payload["router"] = json.load(open(ROUTER_JSON))
        except Exception:
            pass
    try:
        payload["shodan"] = shodan_info()
    except Exception:
        pass
    try:
        payload["skynet_update"] = skynet_update_info()
    except Exception:
        pass
    try:
        payload["tailmon_update"] = tailmon_update_info()
    except Exception:
        pass
    try:
        payload["merlin_update"] = merlin_update_info()
    except Exception:
        pass
    with _ov_lock:
        _ov_cache[key] = (now, payload)
        if len(_ov_cache) > 64:
            for k in sorted(_ov_cache, key=lambda k: _ov_cache[k][0])[:16]:
                _ov_cache.pop(k, None)
    return payload


# ---------------------------------------------------------------- insights (extra tabs)
PROTO_NAMES = {1: "ICMP", 2: "IGMP", 4: "IP-in-IP", 6: "TCP", 17: "UDP", 41: "IPv6", 47: "GRE",
               50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF", 103: "PIM", 112: "VRRP", 132: "SCTP"}
_FLAG_BITS = [(128, "CWR"), (64, "ECE"), (32, "URG"), (16, "ACK"), (8, "PSH"), (4, "RST"), (2, "SYN"), (1, "FIN")]


def _flags_str(f):
    try:
        f = int(f or 0)
    except Exception:
        return "?"
    if not f:
        return "none"
    return ",".join(n for b, n in _FLAG_BITS if f & b)


def _latest_settings(con):
    row = con.execute("SELECT json FROM settings_history ORDER BY at DESC LIMIT 1").fetchone()
    if not row:
        return {}
    try:
        v = parse_settings_js(row[0])
        s = v.get("SkynetSettings")
        return s if isinstance(s, dict) else {}
    except Exception:
        return {}


def _ins_traffic(con, from_ts, to_ts, eff_from, eff_to, detail_ok):
    span = to_ts - from_ts
    bucket = 3600 if span <= 2 * DAY else (21600 if span <= 14 * DAY else DAY)
    rows = con.execute(
        "SELECT (hour / ?) * ? AS b, kind, sum(bytes) AS bytes, sum(hits) AS hits FROM hours "
        "WHERE hour >= ? AND hour < ? GROUP BY b, kind", (bucket, bucket, from_ts, to_ts),
    ).fetchall()
    buckets = {}
    bytes_by_kind = dict(EMPTY_TOTALS)
    hits_by_kind = dict(EMPTY_TOTALS)
    for b, kind, by, hits in rows:
        k = KIND_KEYS.get(kind)
        if not k:
            continue
        rec = buckets.setdefault(b, dict(t=b, **EMPTY_TOTALS))
        rec[k] += int(by or 0)
        bytes_by_kind[k] += int(by or 0)
        hits_by_kind[k] += int(hits or 0)
    out = {
        "bytes_series": [buckets[b] for b in sorted(buckets)],
        "bytes_bucket": bucket,
        "bytes_by_kind": bytes_by_kind,
        "hits_by_kind": hits_by_kind,
        "bytes_total": sum(bytes_by_kind.values()),
        "proto": [], "flags": [], "sports": [], "icmp": [], "heatmap": [],
        "interfaces": [],
        "kind5_filters": [], "kind5_total": 0,
    }
    if not detail_ok:
        return out
    out["proto"] = [
        {"proto": p, "name": PROTO_NAMES.get(p, str(p)), "hits": int(c)}
        for p, c in con.execute(
            "SELECT proto, count(*) FROM events WHERE ts >= ? AND ts < ? GROUP BY proto ORDER BY 2 DESC LIMIT 12",
            (eff_from, eff_to),
        )
    ]
    out["flags"] = [
        {"flags": int(f), "name": _flags_str(f), "hits": int(c)}
        for f, c in con.execute(
            "SELECT flags, count(*) FROM events WHERE proto = 6 AND ts >= ? AND ts < ? GROUP BY flags "
            "ORDER BY 2 DESC LIMIT 12", (eff_from, eff_to),
        )
    ]
    out["sports"] = [
        {"sport": s, "hits": int(c)}
        for s, c in con.execute(
            "SELECT sport, count(*) FROM events WHERE ts >= ? AND ts < ? AND sport IS NOT NULL "
            "GROUP BY sport ORDER BY 2 DESC LIMIT 12", (eff_from, eff_to),
        )
    ]
    out["icmp"] = [
        {"type": t, "code": cd, "hits": int(c)}
        for t, cd, c in con.execute(
            "SELECT icmp_type, icmp_code, count(*) FROM events WHERE proto = 1 AND ts >= ? AND ts < ? "
            "GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 10", (eff_from, eff_to),
        )
    ]
    ifmap = {}
    for iface, kind, c in con.execute(
        "SELECT coalesce(nullif(inif, ''), nullif(outif, ''), '(none)') AS iface, kind, count(*) FROM events "
        "WHERE ts >= ? AND ts < ? GROUP BY iface, kind", (eff_from, eff_to),
    ):
        k = KIND_KEYS.get(kind)
        if not k:
            continue
        rec = ifmap.setdefault(iface, {"in": 0, "out": 0, "invalid": 0, "iot": 0, "list": 0, "total": 0})
        rec[k] += int(c)
        rec["total"] += int(c)
    out["interfaces"] = sorted(
        [dict(iface=iface, **v) for iface, v in ifmap.items()],
        key=lambda r: r["total"], reverse=True,
    )[:15]
    hm = con.execute(
        "SELECT CAST(strftime('%w', ts, 'unixepoch', 'localtime') AS INTEGER) AS w, "
        "CAST(strftime('%H', ts, 'unixepoch', 'localtime') AS INTEGER) AS h, count(*) FROM events "
        "WHERE kind = 1 AND ts >= ? AND ts < ? GROUP BY w, h", (eff_from, eff_to),
    ).fetchall()
    cells = [[0] * 24 for _ in range(7)]
    for w, h, c in hm:
        if w is not None and h is not None and 0 <= w < 7 and 0 <= h < 24:
            cells[w][h] = int(c)
    out["heatmap"] = cells

    agg = {}
    total5 = 0
    for src, c in con.execute(
        "SELECT src, count(*) FROM events WHERE kind = 5 AND ts >= ? AND ts < ? GROUP BY src", (eff_from, eff_to)
    ):
        total5 += c
        fs = filters_for_int(src)
        label = None
        for f in fs:
            if f.startswith("Country:"):
                label = f
                break
        if not label:
            for f in fs:
                if f.startswith("BanMalware:"):
                    label = f
                    break
        if not label and fs:
            label = fs[0]
        if not label:
            label = "Firewall drop (not on a list)"
        rec = agg.setdefault(label, [0, 0])
        rec[0] += c
        rec[1] += 1
    out["kind5_total"] = int(total5)
    out["kind5_filters"] = sorted(
        ({"filter": k, "hits": v[0], "ips": v[1]} for k, v in agg.items()),
        key=lambda r: r["hits"], reverse=True,
    )[:15]
    return out


def _ins_attackers(con, from_ts, to_ts, mode, eff_from, eff_to, detail_ok):
    out = {"rows": [], "scanners": [], "unique_sources": None, "repeat_sources": None, "scanner_count": None}
    if mode == "detail" and detail_ok:
        base = con.execute(
            "SELECT src, count(*) hits, min(ts) first, max(ts) last, count(distinct ts / 86400) days, "
            "count(distinct dport) ports FROM events WHERE kind = 1 AND ts >= ? AND ts < ? "
            "GROUP BY src ORDER BY hits DESC LIMIT 20", (eff_from, eff_to),
        ).fetchall()
        out["unique_sources"] = con.execute(
            "SELECT count(distinct src) FROM events WHERE kind = 1 AND ts >= ? AND ts < ?", (eff_from, eff_to)
        ).fetchone()[0]
        out["repeat_sources"] = con.execute(
            "SELECT count(*) FROM (SELECT src FROM events WHERE kind = 1 AND ts >= ? AND ts < ? "
            "GROUP BY src HAVING count(distinct ts / 86400) >= 2)", (eff_from, eff_to),
        ).fetchone()[0]
        out["scanner_count"] = con.execute(
            "SELECT count(*) FROM (SELECT src FROM events WHERE kind = 1 AND ts >= ? AND ts < ? "
            "GROUP BY src HAVING count(distinct dport) >= 50)", (eff_from, eff_to),
        ).fetchone()[0]
        out["scanners"] = [
            {"ip": ip2str(s), "ports": int(p), "hits": int(h), "country": country_for_int(s)}
            for s, p, h in con.execute(
                "SELECT src, count(distinct dport) p, count(*) h FROM events WHERE kind = 1 AND ts >= ? AND ts < ? "
                "GROUP BY src HAVING p >= 20 ORDER BY p DESC LIMIT 10", (eff_from, eff_to),
            )
        ]
        for src, hits, first, last, days, ports in base:
            ip = ip2str(src)
            tp = con.execute(
                "SELECT dport FROM events WHERE kind = 1 AND src = ? AND ts >= ? AND ts < ? "
                "GROUP BY dport ORDER BY count(*) DESC LIMIT 1", (src, eff_from, eff_to),
            ).fetchone()
            out["rows"].append({
                "ip": ip, "hits": int(hits), "first": first, "last": last, "days": int(days),
                "ports": int(ports), "port": tp[0] if tp else None,
                "country": country_for_int(src), "filters": filters_for_int(src),
            })
        return out

    # rollup: hits/days from days_src, details from whatever events exist in the window
    d0, d1 = day_floor(from_ts), day_floor(to_ts) + DAY
    base = con.execute(
        "SELECT src, sum(hits) hits, count(*) days FROM days_src WHERE kind = 1 AND day >= ? AND day < ? "
        "GROUP BY src ORDER BY hits DESC LIMIT 20", (d0, d1),
    ).fetchall()
    out["unique_sources"] = con.execute(
        "SELECT count(distinct src) FROM days_src WHERE kind = 1 AND day >= ? AND day < ?", (d0, d1)
    ).fetchone()[0]
    out["repeat_sources"] = con.execute(
        "SELECT count(*) FROM (SELECT src FROM days_src WHERE kind = 1 AND day >= ? AND day < ? "
        "GROUP BY src HAVING count(*) >= 2)", (d0, d1),
    ).fetchone()[0]
    for src, hits, days in base:
        ip = ip2str(src)
        first = last = ports = port = None
        if detail_ok:
            r = con.execute(
                "SELECT min(ts), max(ts), count(distinct dport) FROM events WHERE kind = 1 AND src = ? "
                "AND ts >= ? AND ts < ?", (src, eff_from, eff_to),
            ).fetchone()
            if r and r[0] is not None:
                first, last, ports = r[0], r[1], int(r[2])
                tp = con.execute(
                    "SELECT dport FROM events WHERE kind = 1 AND src = ? AND ts >= ? AND ts < ? "
                    "GROUP BY dport ORDER BY count(*) DESC LIMIT 1", (src, eff_from, eff_to),
                ).fetchone()
                port = tp[0] if tp else None
        out["rows"].append({
            "ip": ip, "hits": int(hits), "first": first, "last": last, "days": int(days),
            "ports": ports, "port": port, "country": country_for_int(src), "filters": filters_for_int(src),
        })
    return out


def _ins_lists(con):
    feeds = [dict(r) for r in con.execute(
        "SELECT name, url, enabled, state, entries, checked, success, changed, captured_at FROM skynet_feeds ORDER BY name")]
    countries = [dict(r) for r in con.execute(
        "SELECT code, state, entries, checked, success, changed FROM skynet_countries ORDER BY code")]
    rules = [dict(r) for r in con.execute(
        "SELECT id, kind, action, type, target, entry, comment, display, count, state, created, expires "
        "FROM skynet_rules ORDER BY CASE kind WHEN 'manual' THEN 0 ELSE 1 END, id")]
    aip = [dict(r) for r in con.execute(
        "SELECT domain, first_seen, last_seen, verdict, ips, meta FROM aiprotect ORDER BY last_seen DESC LIMIT 60")]
    ai_count = con.execute("SELECT count(*) FROM aiprotect").fetchone()[0]
    ai_pos = con.execute("SELECT count(*) FROM aiprotect WHERE verdict = 'positive'").fetchone()[0]
    st = _latest_settings(con)
    return {
        "feeds": feeds,
        "countries": countries,
        "rules": rules,
        "aiprotect": aip,
        "aiprotect_total": int(ai_count),
        "aiprotect_positive": int(ai_pos),
        "summary": {
            "feeds_total": len(feeds), "feeds_current": sum(1 for f in feeds if f["state"] == "current"),
            "countries_total": len(countries), "countries_current": sum(1 for c in countries if c["state"] == "current"),
            "manual_bans": sum(1 for r in rules if r["kind"] == "manual" and r["action"] == "ban"),
            "manual_whitelists": sum(1 for r in rules if r["kind"] == "manual" and r["action"] != "ban"),
            "settings": {k: st.get(k) for k in ("version", "protectionstatus", "logmode", "loginvalid", "iotblocked",
                                                "iotlogging", "logfirewall", "blacklist1count", "blacklist2count",
                                                "countrylist", "lookupcountry", "extendedstats") if k in st},
        },
    }


def _ins_activity(con):
    actions = [dict(r) for r in con.execute(
        "SELECT epoch, time, origin, result, area, operation, target, entries, detail, txn AS \"transaction\" "
        "FROM skynet_actions ORDER BY epoch DESC, id DESC LIMIT 150")]
    total_actions = con.execute("SELECT count(*) FROM skynet_actions").fetchone()[0]
    counters = [dict(r) for r in con.execute(
        "SELECT epoch, time, ips, ranges, inbound, outbound FROM ban_counters ORDER BY epoch ASC, id ASC")]
    points = [c for c in counters if c["epoch"] and c["epoch"] > 0]
    points.sort(key=lambda c: c["epoch"])
    # collapse duplicate epochs keeping the last
    dedup = {}
    for c in points:
        dedup[c["epoch"]] = c
    points = [dedup[k] for k in sorted(dedup)]

    history = con.execute("SELECT at, json FROM settings_history ORDER BY at ASC").fetchall()
    changes = []
    prev = None
    for at, raw in history:
        try:
            st = parse_settings_js(raw).get("SkynetSettings") or {}
        except Exception:
            st = {}
        if prev is None:
            changes.append({"at": at, "initial": True, "changes": []})
        else:
            diff = []
            for k in sorted(set(prev) | set(st)):
                if str(prev.get(k)) != str(st.get(k)):
                    diff.append({"key": k, "old": prev.get(k), "new": st.get(k)})
            if diff:
                changes.append({"at": at, "initial": False, "changes": diff})
        prev = st
    changes.reverse()
    st = _latest_settings(con)
    return {
        "actions": actions,
        "actions_total": int(total_actions),
        "ban_points": points,
        "settings_changes": changes,
        "settings": {k: st.get(k) for k in ("version", "protectionstatus", "blacklist1count", "blacklist2count",
                                            "blacklistcountavailable", "logsize", "scriptsha256") if k in st},
        "current_banned": {"ips": st.get("blacklist1count"), "ranges": st.get("blacklist2count")},
    }


def _ins_iot(con, eff_from, eff_to, detail_ok):
    devices = [dict(r) for r in con.execute(
        "SELECT ip, mac, name, state, blocked, captured_at FROM skynet_iot ORDER BY CASE state WHEN 'online' THEN 0 ELSE 1 END, name")]
    st = _latest_settings(con)
    events = []
    total = 0
    names = load_device_names()
    for d in devices:
        if d.get("ip") and d.get("name"):
            names.setdefault(d["ip"], d["name"])
    if detail_ok:
        total = con.execute(
            "SELECT count(*) FROM events WHERE kind = 4 AND ts >= ? AND ts < ?", (eff_from, eff_to)
        ).fetchone()[0]
        rows = []
        for ts, src, dport, proto in con.execute(
                "SELECT ts, src, dport, proto FROM events WHERE kind = 4 AND ts >= ? AND ts < ? "
                "ORDER BY ts DESC LIMIT 30", (eff_from, eff_to)):
            sip = ip2str(src)
            rows.append({"ts": ts, "src": sip, "name": names.get(sip, ""), "dport": dport, "proto": proto})
        events = rows
    return {
        "devices": devices,
        "online": sum(1 for d in devices if d["state"] == "online"),
        "offline": sum(1 for d in devices if d["state"] == "offline"),
        "blocked": sum(1 for d in devices if d["blocked"]),
        "iot_blocked_setting": st.get("iotblocked"), "iot_logging_setting": st.get("iotlogging"),
        "iot_events": events, "iot_events_total": int(total),
    }



def _ins_protection(con, from_ts, to_ts):
    rows = [dict(r) for r in con.execute(
        "SELECT ts, type, mac, src, dst, cat_id, severity, dir, eid FROM aiprot_events "
        "WHERE ts >= ? AND ts < ? ORDER BY ts DESC LIMIT 500", (from_ts, to_ts))]
    names = _mac_name_map()
    # Router client names/hostnames are the usual source for AiProtection MACs;
    # merge them so a reader sees which host owns each MAC, not a bare address.
    try:
        for mac, name, hostname in con.execute("SELECT mac, name, hostname FROM router_clients"):
            key = (mac or "").strip().upper()
            label = (name or hostname or "").strip()
            if key and label:
                names[key] = label
    except Exception:
        pass
    for r in rows:
        r["type_name"] = AI_TYPES.get(int(r.get("type") or 0), "AiProtection")
        mac = (r.get("mac") or "").strip().upper()
        hostname = names.get(mac, "")
        r["hostname"] = hostname
        r["device"] = hostname or r.get("mac") or ""
    summary = {str(t): {"type": t, "name": AI_TYPES[t], "count": 0} for t in AI_TYPES}
    for t, c in con.execute("SELECT type, count(*) FROM aiprot_events WHERE ts >= ? AND ts < ? GROUP BY type", (from_ts, to_ts)):
        if str(t) in summary:
            summary[str(t)]["count"] = int(c)
        else:
            summary[str(t)] = {"type": t, "name": AI_TYPES.get(int(t), "Other"), "count": int(c)}
    top_dst = [{"dst": d, "count": int(c)} for d, c in con.execute(
        "SELECT dst, count(*) c FROM aiprot_events WHERE ts >= ? AND ts < ? AND dst != '' GROUP BY dst ORDER BY c DESC LIMIT 12", (from_ts, to_ts))]
    top_dev = []
    for m, c in con.execute(
            "SELECT mac, count(*) c FROM aiprot_events WHERE ts >= ? AND ts < ? AND mac != '' GROUP BY mac ORDER BY c DESC LIMIT 12",
            (from_ts, to_ts)):
        mac = (m or "").strip().upper()
        hostname = names.get(mac, "")
        top_dev.append({"mac": m, "hostname": hostname, "device": hostname or m, "count": int(c)})
    cov = con.execute("SELECT min(ts), max(ts), count(*) FROM aiprot_events").fetchone()
    bucket = 3600 if (to_ts - from_ts) <= 2 * DAY else DAY
    series = [{"t": t, "count": int(c)} for t, c in con.execute(
        "SELECT (ts / ?) * ? AS b, count(*) FROM aiprot_events WHERE ts >= ? AND ts < ? GROUP BY b ORDER BY b", (bucket, bucket, from_ts, to_ts))]
    return {"events": rows, "events_total": len(rows), "summary": list(summary.values()),
            "top_domains": top_dst, "top_devices": top_dev, "series": series, "series_bucket": bucket,
            "coverage": {"first": cov[0], "last": cov[1], "total": int(cov[2] or 0)},
            "posture": protection_posture()}


def _ins_apps(con, from_ts, to_ts):
    rows = con.execute(
        "SELECT mac, app, cat, hour, sum(tx), sum(rx) FROM app_traffic WHERE hour >= ? AND hour < ? "
        "GROUP BY mac, app, cat, hour", (from_ts, to_ts)).fetchall()
    span = to_ts - from_ts
    bucket = 3600 if span <= 2 * DAY else DAY
    apps, cats, devs, series = {}, {}, {}, {}
    total_tx = total_rx = 0
    for mac, app, cat, hour, tx, rx in rows:
        tx = int(tx or 0); rx = int(rx or 0)
        total_tx += tx; total_rx += rx
        a = apps.setdefault(app, [0, 0]); a[0] += tx; a[1] += rx
        c = cats.setdefault(cat, [0, 0]); c[0] += tx; c[1] += rx
        d = devs.setdefault((mac or "").upper(), {"tx": 0, "rx": 0, "apps": {}})
        d["tx"] += tx; d["rx"] += rx
        ap = d["apps"].setdefault(app, 0); d["apps"][app] = ap + tx + rx
        b = (int(hour) // bucket) * bucket
        s = series.setdefault(b, [0, 0]); s[0] += tx; s[1] += rx
    names = load_device_names()
    mnames = _mac_name_map()
    dev_rows = []
    wnames = {}
    try:
        con2 = _store.reader()
        for r in con2.execute("SELECT mac, name, ip FROM router_clients"):
            wnames[r[0]] = r[1] or r[2] or ""
        con2.close()
    except Exception:
        pass
    for mac, d in devs.items():
        top = sorted(d["apps"].items(), key=lambda kv: -kv[1])[:3]
        dev_rows.append({"mac": mac, "device": mnames.get(mac) or wnames.get(mac) or names.get(mac) or mac,
                         "tx": d["tx"], "rx": d["rx"], "top_apps": [{"app": a, "bytes": b} for a, b in top]})
    dev_rows.sort(key=lambda d: -(d["tx"] + d["rx"]))
    cov = con.execute("SELECT min(hour), max(hour), count(*) FROM app_traffic").fetchone()
    return {
        "totals": {"tx": total_tx, "rx": total_rx},
        "top_apps": sorted(({"app": k, "tx": v[0], "rx": v[1]} for k, v in apps.items()), key=lambda x: -(x["tx"] + x["rx"]))[:15],
        "top_cats": sorted(({"cat": k, "tx": v[0], "rx": v[1]} for k, v in cats.items()), key=lambda x: -(x["tx"] + x["rx"]))[:12],
        "devices": dev_rows[:40],
        "series": [{"t": t, "tx": v[0], "rx": v[1]} for t, v in sorted(series.items())],
        "series_bucket": bucket,
        "coverage": {"first": cov[0], "last": cov[1], "rows": int(cov[2] or 0)},
    }


def _ins_clients(con):
    now = int(time.time())
    names_ip = load_device_names()
    ts_map = tailnet_devices_map()
    rows = []
    cur = con.execute("SELECT mac, name, ip, hostname, conn, ifname, ap, rssi, auth, online, first_seen, last_seen, seed "
                      "FROM router_clients ORDER BY online DESC, last_seen DESC")
    for r in cur.fetchall():
        d = dict(r)
        tn = ts_map.get(d.get("ip")) if d.get("ip") else None
        if tn:
            d["tailnet"] = True
            d["tailnet_name"] = tn.get("hostname") or ""
        if not d.get("name") and d.get("ip"):
            d["name"] = (tn.get("hostname") if tn else "") or names_ip.get(d["ip"]) or ""
        rows.append(d)
    new7 = [r for r in rows if not r.get("seed") and (r.get("first_seen") or 0) >= now - 7 * DAY]
    new24 = [r for r in rows if not r.get("seed") and (r.get("first_seen") or 0) >= now - DAY]
    seeded = con.execute("SELECT value FROM meta WHERE key='clients_seeded_at'").fetchone()
    return {"clients": rows, "online_wifi": sum(1 for r in rows if r.get("conn") == "wifi" and r.get("online")),
            "leased_wired": sum(1 for r in rows if r.get("conn") == "wired"),
            "total_known": len(rows), "new_7d": len(new7), "new_24h": len(new24),
            "new_clients": new7[:30], "tracking_since": int(seeded[0]) if seeded else None}


def _ins_events(con, from_ts, to_ts):
    counts = {r[0]: int(r[1]) for r in con.execute(
        "SELECT category, count(*) FROM router_events WHERE ts >= ? AND ts < ? GROUP BY category", (from_ts, to_ts))}
    rows = [dict(r) for r in con.execute(
        "SELECT ts, category, severity, message FROM router_events WHERE ts >= ? AND ts < ? ORDER BY ts DESC, id DESC LIMIT 400",
        (from_ts, to_ts))]
    cov = con.execute("SELECT min(ts), max(ts), count(*) FROM router_events").fetchone()
    return {"events": rows, "counts": counts, "events_total": sum(counts.values()),
            "coverage": {"first": cov[0], "last": cov[1], "total": int(cov[2] or 0)}}


def crowdsec_feed(since_id=0, limit=500):
    """Read-only NDJSON feed of inbound Skynet events for the CrowdSec bridge.

    Events are returned by increasing row id so the bridge only needs to keep
    one cursor. No router/Skynet state is changed; this is purely a read view.
    """
    if _store is None:
        return []
    try:
        since_id = max(0, int(since_id or 0))
    except (TypeError, ValueError):
        since_id = 0
    try:
        limit = max(1, min(1000, int(limit or 500)))
    except (TypeError, ValueError):
        limit = 500
    con = _store.reader()
    try:
        rows = con.execute(
            "SELECT id, ts, kind, src, dst, dport, proto FROM events "
            "WHERE kind = 1 AND id > ? ORDER BY id ASC LIMIT ?", (since_id, limit)).fetchall()
    finally:
        con.close()
    out = []
    for row in rows:
        out.append({
            "id": row[0], "ts": row[1], "kind": row[2], "event_type": "skynet",
            "action": "blocked", "source_ip": ip2str(row[3]), "target_ip": ip2str(row[4]),
            "dport": row[5], "proto": row[6],
        })
    return out


def crowdsec_latest_event_id():
    """Latest inbound event row id, so a new bridge starts at the live tail."""
    if _store is None:
        return 0
    con = _store.reader()
    try:
        row = con.execute("SELECT max(id) FROM events WHERE kind = 1").fetchone()
        return int(row[0] or 0) if row else 0
    finally:
        con.close()


def investigate(q):
    q = (q or "").strip()
    if not q:
        return {"error": "empty query"}
    store = _store
    if store is None:
        return {"error": "store not ready"}
    con = store.reader()
    now = int(time.time())
    try:
        out = {"q": q, "now": now, "kind": "text", "limits": {}}
        mac = q.upper()
        ip = None
        try:
            ip = str(ipaddress.IPv4Address(q))
        except Exception:
            ip = None
        if ip:
            out["kind"] = "ip"
            val = struct.unpack("!I", ipaddress.IPv4Address(ip).packed)[0]
            totals = {r[0]: int(r[1]) for r in con.execute("SELECT kind, count(*) FROM events WHERE src = ? OR dst = ? GROUP BY kind", (val, val))}
            first, last = con.execute("SELECT min(ts), max(ts) FROM events WHERE src = ? OR dst = ?", (val, val)).fetchone()
            ports = [{"dport": p, "hits": int(c)} for p, c in con.execute(
                "SELECT dport, count(*) c FROM events WHERE (src = ? OR dst = ?) AND dport IS NOT NULL GROUP BY dport ORDER BY c DESC LIMIT 10", (val, val))]
            recent = []
            for r in con.execute("SELECT ts, kind, src, dst, dport, proto FROM events WHERE src = ? OR dst = ? ORDER BY ts DESC LIMIT 25", (val, val)):
                recent.append({"ts": r[0], "kind": r[1], "src": ip2str(r[2]), "dst": ip2str(r[3]), "dport": r[4], "proto": r[5]})
            ai = [dict(r) for r in con.execute(
                "SELECT ts, type, mac, src, dst, severity FROM aiprot_events WHERE src = ? OR dst = ? ORDER BY ts DESC LIMIT 50", (ip, ip))]
            rules = [dict(r) for r in con.execute(
                "SELECT id, kind, action, type, entry, target FROM skynet_rules WHERE entry = ? OR target LIKE ? LIMIT 20", (ip, "%" + ip + "%"))]
            clients = [dict(r) for r in con.execute("SELECT mac, name, ip, conn, online FROM router_clients WHERE ip = ?", (ip,))]
            iot = [dict(r) for r in con.execute("SELECT ip, mac, name, state, blocked FROM skynet_iot WHERE ip = ?", (ip,))]
            out.update({"ip": ip, "country": country_for_int(val), "totals": totals, "first": first, "last": last,
                        "ports": ports, "recent": recent, "aiprotection": ai, "rules": rules, "clients": clients,
                        "iot": iot, "filters": filters_for_int(val), "name": load_device_names().get(ip, ""),
                        "dns": dns_service.investigate(DATA, ips=[ip], limit=50, client_names=dns_client_names()),
                        "crowdsec": crowdsec_service.investigate(DATA, ips=[ip])})
            tn = tailnet_for_ip(ip)
            if tn:
                out["tailnet"] = dict(tn, found=True)
            elif is_tailnet_ip(ip):
                out["tailnet"] = {"found": False, "ip": ip}
        elif MAC_RE.match(mac):
            out["kind"] = "mac"
            hexmac = mac.replace(":", "")
            clients = [dict(r) for r in con.execute("SELECT mac, name, ip, conn, rssi, online, first_seen, last_seen FROM router_clients WHERE mac = ?", (mac,))]
            ai = [dict(r) for r in con.execute("SELECT ts, type, mac, src, dst, severity FROM aiprot_events WHERE upper(mac) = ? ORDER BY ts DESC LIMIT 60", (mac,))]
            ev = []
            try:
                for r in con.execute("SELECT ts, kind, src, dst, dport, proto FROM events WHERE upper(hex(mac)) = ? ORDER BY ts DESC LIMIT 25", (hexmac,)):
                    ev.append({"ts": r[0], "kind": r[1], "src": ip2str(r[2]), "dst": ip2str(r[3]), "dport": r[4], "proto": r[5]})
            except Exception:
                pass
            iot = [dict(r) for r in con.execute("SELECT ip, mac, name, state, blocked FROM skynet_iot WHERE upper(mac) = ?", (mac,))]
            ips = [c.get("ip") for c in clients if c.get("ip")]
            out.update({"mac": mac, "clients": clients, "aiprotection": ai, "events": ev, "iot": iot,
                        "dns": dns_service.investigate(DATA, ips=ips, limit=50, client_names=dns_client_names()),
                        "crowdsec": crowdsec_service.investigate(DATA, ips=ips)})
        else:
            like = "%" + q + "%"
            out["kind"] = "text"
            out["aiprotection"] = [dict(r) for r in con.execute(
                "SELECT ts, type, mac, src, dst, severity FROM aiprot_events WHERE dst LIKE ? OR src LIKE ? ORDER BY ts DESC LIMIT 60", (like, like))]
            out["apps"] = [dict(r) for r in con.execute(
                "SELECT mac, app, cat, sum(tx) tx, sum(rx) rx FROM app_traffic WHERE app LIKE ? OR cat LIKE ? GROUP BY mac, app, cat ORDER BY (tx+rx) DESC LIMIT 30", (like, like))]
            out["rules"] = [dict(r) for r in con.execute(
                "SELECT id, kind, action, type, entry, target, comment FROM skynet_rules WHERE entry LIKE ? OR target LIKE ? OR comment LIKE ? LIMIT 30", (like, like, like))]
            out["clients"] = [dict(r) for r in con.execute(
                "SELECT mac, name, ip, conn, online FROM router_clients WHERE name LIKE ? OR ip LIKE ? OR mac LIKE ? LIMIT 30", (like, like, like))]
            out["iot"] = [dict(r) for r in con.execute(
                "SELECT ip, mac, name, state, blocked FROM skynet_iot WHERE name LIKE ? OR ip LIKE ? OR mac LIKE ? LIMIT 30", (like, like, like))]
            out["router_events"] = [dict(r) for r in con.execute(
                "SELECT ts, category, severity, message FROM router_events WHERE message LIKE ? ORDER BY ts DESC LIMIT 40", (like,))]
            out["ai_domains"] = [{"dst": d, "count": int(c)} for d, c in con.execute(
                "SELECT dst, count(*) c FROM aiprot_events WHERE dst LIKE ? GROUP BY dst ORDER BY c DESC LIMIT 20", (like,))]
            out["tailnet_devices"] = tailnet_search(q)
            out["dns"] = dns_service.investigate(DATA, text=q, limit=50, client_names=dns_client_names())
            out["crowdsec"] = crowdsec_service.investigate(DATA, text=q)
        return out
    finally:
        con.close()


# ---------------------------------------------------------------- MCP server (AI access)
_MCP_RANGE_SPANS = {"24h": DAY, "7d": 7 * DAY, "30d": 30 * DAY, "90d": 90 * DAY}


def _mcp_range(args):
    """Resolve MCP range/from/to arguments to (from_ts, to_ts), bounded to a sane range."""
    now = int(time.time())
    frm, to = args.get("from"), args.get("to")
    if frm is not None or to is not None:
        try:
            from_ts = int(frm) if frm is not None else now - DAY
            to_ts = int(to) if to is not None else now
        except Exception:
            raise ValueError("from/to must be unix timestamps")
        if _bad_range(from_ts, to_ts):
            raise ValueError("bad from/to range")
        return from_ts, to_ts
    rng = str(args.get("range") or "24h").strip().lower()
    span = _MCP_RANGE_SPANS.get(rng, DAY)
    return now - span, now


def _mcp_limit(args, default=50, maximum=200):
    try:
        n = int(args.get("limit", default))
    except Exception:
        raise ValueError("limit must be a number")
    return max(1, min(maximum, n))


def _mcp_str(args, key, required=False, maxlen=240):
    v = args.get(key)
    if v is None:
        if required:
            raise ValueError(key + " is required")
        return ""
    out = str(v).strip()
    if not out and required:
        raise ValueError(key + " is required")
    if len(out) > maxlen:
        raise ValueError(key + " is too long")
    return out


def _mcp_trim(obj, limit):
    """Cap lists recursively so an MCP result never dumps an unbounded payload."""
    if isinstance(obj, list):
        return [_mcp_trim(x, limit) for x in obj[:limit]]
    if isinstance(obj, dict):
        return {k: _mcp_trim(v, limit) for k, v in obj.items()}
    return obj


def _mcp_read_status():
    try:
        st = json.load(open(STATUS)) if os.path.exists(STATUS) else {}
    except Exception:
        st = {}
    router = {}
    try:
        router = json.load(open(ROUTER_JSON)) if os.path.exists(ROUTER_JSON) else {}
    except Exception:
        pass
    return st, router


def _mcp_alert_actions_table():
    mcp_service.ensure_tables(STORE_PATH)


def _mcp_tool_status(args, token):
    st, router = _mcp_read_status()
    dns = dns_service.public_state(DATA)
    dcfg = dns.get("config") or {}
    event_count = None
    if _store:
        try:
            con = _store.reader()
            try:
                event_count = con.execute("SELECT count(*) FROM events").fetchone()[0]
            finally:
                con.close()
        except Exception:
            pass
    return {
        "version": APP_VERSION,
        "generated_at": int(time.time()),
        "router": {k: router.get(k) for k in ("model", "firmware", "uptime", "wan_ip", "lan_ip") if router.get(k) is not None},
        "sync": {"ok": bool(st.get("ok")), "last_success": st.get("last_success"), "last_attempt": st.get("last_attempt"),
                 "error": st.get("error"), "mode": cfg().get("connection_mode", "pull")},
        "integrations": {
            "dns": {"enabled": bool(dcfg.get("enabled")), "provider": dcfg.get("provider") or "adguard",
                    "status": (dns.get("status") or {}).get("status") or ("disabled" if not dcfg.get("enabled") else "waiting")},
            "update_check": bool(cfg().get("update_check")),
            "auth_enabled": bool(_auth_on()),
            "mcp_enabled": bool(mcp_service.load_config(DATA).get("enabled")),
        },
        "data": {"events": event_count},
    }


def _mcp_tool_overview(args, token):
    from_ts, to_ts = _mcp_range(args)
    limit = _mcp_limit(args, 20, 100)
    ov = get_overview(from_ts, to_ts)
    if isinstance(ov, dict):
        ov = {k: v for k, v in ov.items() if k not in ("viewer", "status", "router")}
    return {"generated_at": int(time.time()), "from": from_ts, "to": to_ts, "limit": limit,
            "overview": _mcp_trim(ov, limit)}


def _mcp_tool_investigate(args, token):
    q = _mcp_str(args, "query", required=True, maxlen=200)
    limit = _mcp_limit(args, 25, 100)
    section = _mcp_str(args, "section", maxlen=40).lower()
    d = investigate(q)
    if d.get("error"):
        raise ValueError(d["error"])
    if section:
        picks = {"skynet": ("totals", "ports", "recent", "rules", "filters", "events"),
                 "dns": ("dns",), "aiprotection": ("aiprotection", "ai_domains"),
                 "clients": ("clients", "iot"), "apps": ("apps",), "router": ("router_events",),
                 "tailnet": ("tailnet", "tailnet_devices")}.get(section)
        if picks is None:
            raise ValueError("section must be skynet, dns, aiprotection, clients, apps, router or tailnet")
        d = {k: v for k, v in d.items() if k in ("q", "kind", "ip", "mac", "name", "country", "first", "last") or k in picks}
    return {"generated_at": int(time.time()), "limit": limit, "result": _mcp_trim(d, limit)}


def _mcp_tool_events(args, token):
    from_ts, to_ts = _mcp_range(args)
    limit = _mcp_limit(args, 50, 200)
    where = ["ts >= ?", "ts <= ?"]
    qargs = [from_ts, to_ts]
    kind = args.get("kind")
    if kind is not None and str(kind).strip() != "":
        try:
            k = int(kind)
        except Exception:
            raise ValueError("kind must be 1-5")
        if k not in (1, 2, 3, 4, 5):
            raise ValueError("kind must be 1-5")
        where.append("kind = ?"); qargs.append(k)
    ip = _mcp_str(args, "ip", maxlen=64)
    if ip:
        try:
            val = struct.unpack("!I", ipaddress.IPv4Address(ip).packed)[0]
        except Exception:
            raise ValueError("ip must be an IPv4 address")
        where.append("(src = ? OR dst = ?)"); qargs.extend([val, val])
    port = args.get("port")
    if port is not None and str(port).strip() != "":
        try:
            p = int(port)
        except Exception:
            raise ValueError("port must be a number")
        if not 0 <= p <= 65535:
            raise ValueError("port must be 0-65535")
        where.append("(dport = ? OR sport = ?)"); qargs.extend([p, p])
    sql = ("SELECT ts,kind,src,dst,proto,sport,dport,len,inif,outif FROM events WHERE " + " AND ".join(where) +
           " ORDER BY ts DESC LIMIT ?")
    qargs.append(limit)
    con = _store.reader()
    try:
        rows = []
        for r in con.execute(sql, qargs):
            rows.append({"ts": r[0], "kind": r[1], "src": ip2str(r[2]), "dst": ip2str(r[3]),
                         "proto": r[4], "proto_name": PROTO_NAMES.get(int(r[4] or 0), str(r[4])),
                         "sport": r[5], "dport": r[6], "bytes": r[7], "inif": r[8], "outif": r[9]})
    finally:
        con.close()
    return {"generated_at": int(time.time()), "from": from_ts, "to": to_ts, "count": len(rows), "events": rows}


def _mcp_tool_dns(args, token):
    from_ts, to_ts = _mcp_range(args)
    limit = _mcp_limit(args, 50, 100)
    verdict = _mcp_str(args, "verdict", maxlen=20).lower()
    if verdict and verdict not in ("blocked", "allowed", "rewrite"):
        raise ValueError("verdict must be blocked, allowed or rewrite")
    d = dns_service.payload(DATA, search=_mcp_str(args, "search", maxlen=120),
                            client=_mcp_str(args, "client", maxlen=80),
                            verdict=verdict,
                            limit=limit, from_ts=from_ts, to_ts=to_ts, client_names=dns_client_names())
    keep = ("generated_at", "enabled", "providers", "status", "summary", "top_blocked", "top_queried",
            "top_clients", "filters", "recent", "tracked_from", "search", "client", "verdict")
    out = {k: d.get(k) for k in keep if k in d}
    out["from"] = from_ts; out["to"] = to_ts; out["limit"] = limit
    return _mcp_trim(out, limit)


def _mcp_tool_crowdsec(args, token):
    """Read-only CrowdSec decisions/summary for AI clients; cached by the service."""
    limit = _mcp_limit(args, 50, 200)
    d = crowdsec_service.payload(DATA, search=_mcp_str(args, "search", maxlen=120),
                                 scope=_mcp_str(args, "scope", maxlen=20), limit=limit)
    keep = ("generated_at", "enabled", "config", "status", "summary", "decisions", "total", "search", "scope")
    return _mcp_trim({k: d.get(k) for k in keep if k in d}, limit)


def _mcp_tool_clients(args, token):
    limit = _mcp_limit(args, 50, 200)
    search = _mcp_str(args, "search", maxlen=120)
    con = _store.reader()
    try:
        if search:
            like = "%" + search + "%"
            rows = con.execute("SELECT mac,name,hostname,ip,conn,rssi,online,first_seen,last_seen,seed FROM router_clients "
                               "WHERE name LIKE ? OR hostname LIKE ? OR ip LIKE ? OR mac LIKE ? ORDER BY online DESC, last_seen DESC LIMIT ?",
                               (like, like, like, like, limit)).fetchall()
        else:
            rows = con.execute("SELECT mac,name,hostname,ip,conn,rssi,online,first_seen,last_seen,seed FROM router_clients "
                               "ORDER BY online DESC, last_seen DESC LIMIT ?", (limit,)).fetchall()
        out = [{"mac": r[0], "name": r[1], "hostname": r[2], "ip": r[3], "conn": r[4], "rssi": r[5],
                "online": bool(r[6]), "first_seen": r[7], "last_seen": r[8], "seed": bool(r[9])} for r in rows]
    finally:
        con.close()
    return {"generated_at": int(time.time()), "count": len(out), "clients": out}


def _mcp_tool_alerts(args, token):
    limit = _mcp_limit(args, 50, 200)
    where, qargs = [], []
    sev = _mcp_str(args, "severity", maxlen=20).lower()
    if sev:
        if sev not in SEV_RANK:
            raise ValueError("severity must be info, warning or critical")
        where.append("severity = ?"); qargs.append(sev)
    rule = _mcp_str(args, "rule", maxlen=80)
    if rule:
        where.append("event = ?"); qargs.append(rule)
    since = args.get("since")
    if since is not None and str(since).strip() != "":
        try:
            where.append("ts >= ?"); qargs.append(int(since))
        except Exception:
            raise ValueError("since must be a unix timestamp")
    sql = ("SELECT ts,event,severity,title,message,channel,status,error FROM alert_log" +
           (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY id DESC LIMIT ?")
    qargs.append(limit)
    con = _store.reader()
    try:
        alerts = [dict(ts=r[0], event=r[1], severity=r[2], title=r[3], message=r[4], channel=r[5], status=r[6], error=r[7])
                  for r in con.execute(sql, qargs).fetchall()]
        _mcp_alert_actions_table()
        acks = [dict(alert_id=r[0], acked=bool(r[1]), tags=json.loads(r[2] or "[]"), updated_at=r[3], updated_by=r[4])
                for r in con.execute("SELECT alert_id,acked,tags,updated_at,updated_by FROM alert_acks ORDER BY updated_at DESC LIMIT ?", (limit,)).fetchall()]
    finally:
        con.close()
    return {"generated_at": int(time.time()), "count": len(alerts), "alerts": alerts, "acks": acks}


def _mcp_tool_updates(args, token):
    def clean(x):
        if not isinstance(x, dict):
            return {}
        keep = ("enabled", "id", "name", "model", "current", "installed", "latest", "filename", "update_available",
                "checked_at", "ok", "error", "url", "source")
        return {k: x.get(k) for k in keep if k in x}
    return {"generated_at": int(time.time()),
            "products": {"argus": clean(argus_update_info()), "skynet": clean(skynet_update_info()),
                         "tailmon": clean(tailmon_update_info()), "merlin": clean(merlin_update_info()),
                         "dns": clean(dns_service.project_update_info(DATA)),
                         "crowdsec": clean(crowdsec_update_info())}}


def _mcp_alert_ack_row(con, alert_id, token_label):
    row = con.execute("SELECT alert_id,acked,tags,updated_at,updated_by FROM alert_acks WHERE alert_id=?", (alert_id,)).fetchone()
    if row:
        return {"alert_id": row[0], "acked": bool(row[1]), "tags": json.loads(row[2] or "[]"),
                "updated_at": row[3], "updated_by": row[4]}
    return {"alert_id": alert_id, "acked": False, "tags": [], "updated_at": 0, "updated_by": token_label}


def _mcp_tool_ack(args, token):
    alert_id = _mcp_str(args, "alert_id", required=True, maxlen=240)
    ack_raw = args.get("ack", True)
    if isinstance(ack_raw, str):
        ack = ack_raw.strip().lower() not in ("0", "false", "no", "off")
    else:
        ack = bool(ack_raw)
    _mcp_alert_actions_table()
    con = sqlite3.connect(STORE_PATH, timeout=30)
    try:
        row = _mcp_alert_ack_row(con, alert_id, token.get("label") or "")
        tags = row["tags"]
        now = int(time.time())
        con.execute("INSERT INTO alert_acks(alert_id,acked,tags,updated_at,updated_by) VALUES(?,?,?,?,?) "
                    "ON CONFLICT(alert_id) DO UPDATE SET acked=excluded.acked, updated_at=excluded.updated_at, updated_by=excluded.updated_by",
                    (alert_id, 1 if ack else 0, json.dumps(tags), now, token.get("label") or ""))
        con.commit()
    finally:
        con.close()
    return {"alert_id": alert_id, "acked": ack, "tags": tags, "updated_at": now, "updated_by": token.get("label") or ""}


def _mcp_str_list(args, key):
    v = args.get(key)
    if v is None:
        return []
    if isinstance(v, str):
        vals = [v]
    elif isinstance(v, list):
        vals = v
    else:
        raise ValueError(key + " must be a string or list of strings")
    out = []
    for x in vals:
        s = str(x).strip()[:60]
        if s and s not in out:
            out.append(s)
        if len(out) >= 20:
            break
    return out


def _mcp_tool_tag(args, token):
    alert_id = _mcp_str(args, "alert_id", required=True, maxlen=240)
    add = _mcp_str_list(args, "add")
    remove = _mcp_str_list(args, "remove")
    _mcp_alert_actions_table()
    con = sqlite3.connect(STORE_PATH, timeout=30)
    try:
        row = _mcp_alert_ack_row(con, alert_id, token.get("label") or "")
        tags = [t for t in row["tags"] if t not in remove]
        for t in add:
            if t not in tags:
                tags.append(t)
        tags = tags[:40]
        now = int(time.time())
        con.execute("INSERT INTO alert_acks(alert_id,acked,tags,updated_at,updated_by) VALUES(?,?,?,?,?) "
                    "ON CONFLICT(alert_id) DO UPDATE SET tags=excluded.tags, updated_at=excluded.updated_at, updated_by=excluded.updated_by",
                    (alert_id, 1 if row["acked"] else 0, json.dumps(tags), now, token.get("label") or ""))
        con.commit()
    finally:
        con.close()
    return {"alert_id": alert_id, "acked": row["acked"], "tags": tags, "updated_at": now, "updated_by": token.get("label") or ""}


def _mcp_tool_save_note(args, token):
    entity = _mcp_str(args, "entity", required=True, maxlen=240)
    note = _mcp_str(args, "note", required=True, maxlen=4000)
    alert_id = _mcp_str(args, "alert_id", maxlen=240)
    _mcp_alert_actions_table()
    con = sqlite3.connect(STORE_PATH, timeout=30)
    try:
        now = int(time.time())
        cur = con.execute("INSERT INTO investigation_notes(ts,entity,alert_id,note,token_label) VALUES(?,?,?,?,?)",
                          (now, entity, alert_id or None, note, token.get("label") or ""))
        con.commit()
        nid = int(cur.lastrowid)
    finally:
        con.close()
    return {"id": nid, "ts": now, "entity": entity, "alert_id": alert_id or None,
            "note": note, "token_label": token.get("label") or ""}


def _mcp_tool_notes(args, token):
    limit = _mcp_limit(args, 50, 200)
    search = _mcp_str(args, "search", maxlen=200)
    entity = _mcp_str(args, "entity", maxlen=240)
    where, qargs = [], []
    if entity:
        where.append("entity = ?"); qargs.append(entity)
    if search:
        like = "%" + search + "%"
        where.append("(entity LIKE ? OR note LIKE ? OR coalesce(alert_id,'') LIKE ?)")
        qargs.extend([like, like, like])
    _mcp_alert_actions_table()
    con = sqlite3.connect(STORE_PATH, timeout=30)
    try:
        sql = ("SELECT id,ts,entity,alert_id,note,token_label FROM investigation_notes" +
               (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY ts DESC LIMIT ?")
        qargs.append(limit)
        notes = [dict(id=r[0], ts=r[1], entity=r[2], alert_id=r[3], note=r[4], token_label=r[5]) for r in con.execute(sql, qargs).fetchall()]
    finally:
        con.close()
    return {"generated_at": int(time.time()), "count": len(notes), "notes": notes}


def _mcp_tool_delete_note(args, token):
    try:
        note_id = int(args.get("note_id"))
    except Exception:
        raise ValueError("note_id must be a number")
    _mcp_alert_actions_table()
    con = sqlite3.connect(STORE_PATH, timeout=30)
    try:
        cur = con.execute("DELETE FROM investigation_notes WHERE id=?", (note_id,))
        con.commit()
        deleted = bool(cur.rowcount)
    finally:
        con.close()
    return {"note_id": note_id, "deleted": deleted}


def _mcp_tools_defs():
    rng = {"type": "string", "enum": ["24h", "7d", "30d", "90d"], "description": "Relative window; default 24h."}
    frm = {"type": "integer", "description": "Unix start timestamp; overrides range with to."}
    to = {"type": "integer", "description": "Unix end timestamp; overrides range with from."}
    return [
        {"name": "argus_status", "scope": "read", "description": "ARGUS version, router sync state, data freshness and enabled integrations.",
         "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
        {"name": "argus_overview", "scope": "read", "description": "Overview totals and top attackers/countries/ports for a time range.",
         "inputSchema": {"type": "object", "properties": {"range": rng, "from": frm, "to": to,
                          "limit": {"type": "integer", "minimum": 1, "maximum": 100}}, "additionalProperties": False}},
        {"name": "argus_investigate", "scope": "read", "description": "Investigate an IP, MAC, domain, device or text across DNS, Skynet, AiProtection, clients, apps, router events and tailnet.",
         "inputSchema": {"type": "object", "properties": {"query": {"type": "string", "description": "IP, MAC, domain, hostname or free text."},
                          "section": {"type": "string", "enum": ["skynet", "dns", "aiprotection", "clients", "apps", "router", "tailnet"]},
                          "limit": {"type": "integer", "minimum": 1, "maximum": 100}}, "required": ["query"], "additionalProperties": False}},
        {"name": "argus_list_events", "scope": "read", "description": "Recent Skynet events filtered by kind, IP address, port and time range.",
         "inputSchema": {"type": "object", "properties": {"range": rng, "from": frm, "to": to,
                          "kind": {"type": "integer", "minimum": 1, "maximum": 5}, "ip": {"type": "string"},
                          "port": {"type": "integer", "minimum": 0, "maximum": 65535},
                          "limit": {"type": "integer", "minimum": 1, "maximum": 200}}, "additionalProperties": False}},
        {"name": "argus_dns_summary", "scope": "read", "description": "DNS filtering totals, top blocked domains, top clients with hostnames, filters and recent query rows.",
         "inputSchema": {"type": "object", "properties": {"range": rng, "from": frm, "to": to,
                          "search": {"type": "string"}, "client": {"type": "string"},
                          "verdict": {"type": "string", "enum": ["blocked", "allowed", "rewrite"]},
                          "limit": {"type": "integer", "minimum": 1, "maximum": 100}}, "additionalProperties": False}},
        {"name": "argus_list_clients", "scope": "read", "description": "Connected devices and DHCP clients with names, IPs, MACs and online status.",
         "inputSchema": {"type": "object", "properties": {"search": {"type": "string"},
                          "limit": {"type": "integer", "minimum": 1, "maximum": 200}}, "additionalProperties": False}},
        {"name": "argus_list_alerts", "scope": "read", "description": "Recent notification/alert log entries, optionally filtered by severity, rule or time, plus alert acknowledgements and tags.",
         "inputSchema": {"type": "object", "properties": {"severity": {"type": "string", "enum": ["info", "warning", "critical"]},
                          "rule": {"type": "string"}, "since": {"type": "integer"},
                          "limit": {"type": "integer", "minimum": 1, "maximum": 200}}, "additionalProperties": False}},
        {"name": "argus_update_status", "scope": "read", "description": "Current and latest versions and update availability for ARGUS, Skynet, TAILMON, Asuswrt-Merlin and the enabled DNS source.",
         "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
        {"name": "argus_crowdsec_summary", "scope": "read", "description": "CrowdSec LAPI connection status, active decision counts and recent cached decisions.",
         "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 200}}, "additionalProperties": False}},
        {"name": "argus_list_crowdsec_decisions", "scope": "read", "description": "List cached CrowdSec decisions, optionally filtered by search text or scope (Ip/Range).",
         "inputSchema": {"type": "object", "properties": {"search": {"type": "string"}, "scope": {"type": "string", "enum": ["Ip", "Range"]}, "limit": {"type": "integer", "minimum": 1, "maximum": 200}}, "additionalProperties": False}},
        {"name": "argus_ack_alert", "scope": "write", "description": "Acknowledge or un-acknowledge an alert (reversible). Requires a read+write token.",
         "inputSchema": {"type": "object", "properties": {"alert_id": {"type": "string"}, "ack": {"type": "boolean", "default": True}},
                          "required": ["alert_id"], "additionalProperties": False}},
        {"name": "argus_tag_alert", "scope": "write", "description": "Add or remove tags on an alert (reversible). Requires a read+write token.",
         "inputSchema": {"type": "object", "properties": {"alert_id": {"type": "string"},
                          "add": {"type": "array", "items": {"type": "string"}}, "remove": {"type": "array", "items": {"type": "string"}}},
                          "required": ["alert_id"], "additionalProperties": False}},
        {"name": "argus_save_investigation_note", "scope": "write", "description": "Save an investigation note against an entity or alert. Requires a read+write token.",
         "inputSchema": {"type": "object", "properties": {"entity": {"type": "string"}, "note": {"type": "string"},
                          "alert_id": {"type": "string"}}, "required": ["entity", "note"], "additionalProperties": False}},
        {"name": "argus_list_investigation_notes", "scope": "read", "description": "List saved investigation notes, optionally filtered by entity or text.",
         "inputSchema": {"type": "object", "properties": {"entity": {"type": "string"}, "search": {"type": "string"},
                          "limit": {"type": "integer", "minimum": 1, "maximum": 200}}, "additionalProperties": False}},
        {"name": "argus_delete_investigation_note", "scope": "write", "description": "Delete a saved investigation note (reversible by re-saving). Requires a read+write token.",
         "inputSchema": {"type": "object", "properties": {"note_id": {"type": "integer"}}, "required": ["note_id"], "additionalProperties": False}},
    ]


MCP_TOOLS = _mcp_tools_defs()
_MCP_DISPATCH = {
    "argus_status": _mcp_tool_status, "argus_overview": _mcp_tool_overview,
    "argus_investigate": _mcp_tool_investigate, "argus_list_events": _mcp_tool_events,
    "argus_dns_summary": _mcp_tool_dns, "argus_list_clients": _mcp_tool_clients,
    "argus_list_alerts": _mcp_tool_alerts, "argus_update_status": _mcp_tool_updates,
    "argus_crowdsec_summary": _mcp_tool_crowdsec, "argus_list_crowdsec_decisions": _mcp_tool_crowdsec,
    "argus_ack_alert": _mcp_tool_ack, "argus_tag_alert": _mcp_tool_tag,
    "argus_save_investigation_note": _mcp_tool_save_note,
    "argus_list_investigation_notes": _mcp_tool_notes,
    "argus_delete_investigation_note": _mcp_tool_delete_note,
}


def mcp_dispatch(name, args, token):
    fn = _MCP_DISPATCH.get(name)
    if fn is None:
        raise ValueError("unknown tool")
    if _store is None:
        raise ValueError("store not ready")
    return fn(args or {}, token or {})


def mcp_public_state():
    cfgm = mcp_service.load_config(DATA)
    tokens = mcp_service.list_tokens(STORE_PATH)
    active = [t for t in tokens if not t.get("revoked")]
    return {"enabled": bool(cfgm.get("enabled")), "endpoint": "/mcp",
            "tokens": tokens, "active_tokens": len(active),
            "tools": [{"name": t["name"], "description": t["description"], "scope": t.get("scope", "read"),
                       "readOnly": t.get("scope", "read") == "read"} for t in MCP_TOOLS],
            "audit": mcp_service.recent_audit(STORE_PATH, 40)}


def export_dataset(dataset, fmt, from_ts, to_ts):
    store = _store
    if store is None:
        raise RuntimeError("store not ready")
    con = store.reader()
    now = int(time.time())
    try:
        if from_ts is None:
            from_ts = 0
        if to_ts is None:
            to_ts = now + DAY
        cols, rows = [], []
        if dataset == "aiprotection":
            cols = ["ts", "type", "mac", "src", "dst", "category_id", "severity", "dir", "event_id"]
            cur = con.execute("SELECT ts,type,mac,src,dst,cat_id,severity,dir,eid FROM aiprot_events WHERE ts>=? AND ts<? ORDER BY ts", (from_ts, to_ts))
            rows = [list(r) for r in cur]
        elif dataset == "router_events":
            cols = ["ts", "category", "severity", "message"]
            cur = con.execute("SELECT ts,category,severity,message FROM router_events WHERE ts>=? AND ts<? ORDER BY ts", (from_ts, to_ts))
            rows = [list(r) for r in cur]
        elif dataset == "clients":
            cols = ["mac", "name", "ip", "hostname", "conn", "ap", "ifname", "rssi", "auth", "online", "first_seen", "last_seen"]
            cur = con.execute("SELECT mac,name,ip,hostname,conn,ap,ifname,rssi,auth,online,first_seen,last_seen FROM router_clients ORDER BY online DESC, last_seen DESC")
            rows = [list(r) for r in cur]
        elif dataset == "app_traffic":
            cols = ["mac", "app", "cat", "hour", "tx", "rx"]
            cur = con.execute("SELECT mac,app,cat,hour,tx,rx FROM app_traffic WHERE hour>=? AND hour<? ORDER BY hour DESC, tx DESC", (from_ts, to_ts))
            rows = [list(r) for r in cur]
        elif dataset == "settings":
            cols = ["at", "key", "old", "new"]
            prev = None
            for at, raw in con.execute("SELECT at, json FROM settings_history ORDER BY at ASC"):
                try:
                    st = parse_settings_js(raw).get("SkynetSettings") or {}
                except Exception:
                    st = {}
                if prev is not None:
                    for k in sorted(set(prev) | set(st)):
                        if str(prev.get(k)) != str(st.get(k)):
                            rows.append([at, k, prev.get(k), st.get(k)])
                prev = st
        elif dataset == "attackers":
            cols = ["ip", "hits", "first_seen", "last_seen", "country", "name"]
            names = load_device_names()
            for src, c, mn, mx in con.execute("SELECT src, count(*) c, min(ts), max(ts) FROM events WHERE kind=1 AND ts>=? AND ts<? GROUP BY src ORDER BY c DESC", (from_ts, to_ts)):
                rows.append([ip2str(src), int(c), mn, mx, country_for_int(src), names.get(ip2str(src), "")])
        elif dataset == "traffic":
            cols = ["hour", "kind", "hits", "bytes"]
            cur = con.execute("SELECT hour,kind,hits,bytes FROM hours WHERE hour>=? AND hour<? ORDER BY hour", (from_ts, to_ts))
            rows = [list(r) for r in cur]
        else:
            raise ValueError("unknown dataset")
        if fmt == "json":
            return ("%s.json" % dataset, "application/json", json.dumps([dict(zip(cols, r)) for r in rows], indent=1).encode())
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(cols)
        w.writerows(rows)
        return ("%s.csv" % dataset, "text/csv; charset=utf-8", buf.getvalue().encode())
    finally:
        con.close()


def build_insights(tab, from_ts, to_ts):
    store = _store
    if store is None or not os.path.isfile(STORE_PATH):
        return {"error": "store not ready"}
    now = int(time.time())
    con = store.reader()
    try:
        _sm = con.execute("SELECT value FROM meta WHERE key='source_max_ts'").fetchone()
        source_max = int(_sm[0]) if _sm else 0
        hours_from = con.execute("SELECT min(hour) FROM hours").fetchone()[0]
        detail_from = con.execute("SELECT min(ts) FROM events").fetchone()[0]
        detail_to = con.execute("SELECT max(ts) FROM events").fetchone()[0]
        if to_ts is None:
            to_ts = source_max or now
        if from_ts is None:
            from_ts = to_ts - DAY
        to_ts = int(min(to_ts, source_max or to_ts))
        from_ts = int(from_ts)
        if from_ts >= to_ts:
            from_ts = to_ts - DAY
        span = to_ts - from_ts
        mode = "detail" if (span <= 7 * DAY and detail_from is not None and from_ts >= int(detail_from)) else "rollup"
        eff_from = max(from_ts, int(detail_from)) if detail_from is not None else None
        eff_to = min(to_ts, int(detail_to)) if detail_to is not None else None
        detail_ok = eff_from is not None and eff_to is not None and eff_from < eff_to

        base = {
            "generated_at": now, "tab": tab, "source_max_ts": source_max, "from": from_ts, "to": to_ts,
            "span": span, "mode": mode, "hours_from": hours_from, "detail_from": detail_from,
            "detail_to": detail_to, "eff_from": eff_from, "eff_to": eff_to, "detail_ok": detail_ok,
            "retention_days": store.retention_days,
        }
        if tab == "traffic":
            base.update(_ins_traffic(con, from_ts, to_ts, eff_from, eff_to, detail_ok))
        elif tab == "attackers":
            base.update(_ins_attackers(con, from_ts, to_ts, mode, eff_from, eff_to, detail_ok))
        elif tab == "lists":
            base.update(_ins_lists(con))
        elif tab == "activity":
            base.update(_ins_activity(con))
        elif tab == "iot":
            base.update(_ins_iot(con, eff_from, eff_to, detail_ok))
        elif tab == "protection":
            base.update(_ins_protection(con, from_ts, to_ts))
        elif tab == "apps":
            base.update(_ins_apps(con, from_ts, to_ts))
        elif tab == "clients":
            base.update(_ins_clients(con))
        elif tab == "events":
            base.update(_ins_events(con, from_ts, to_ts))
        elif tab == "tailnet":
            base.update(build_tailnet(con, from_ts, to_ts))
        else:
            return {"error": "unknown tab"}
        return base
    finally:
        con.close()


def get_insights(tab, from_ts, to_ts):
    now = time.time()
    span = (to_ts or 0) - (from_ts or 0)
    if from_ts and to_ts and span > 7 * DAY:
        key = ("i", tab, from_ts // 300, to_ts // 300)
        ttl = 120
    else:
        key = ("i", tab, from_ts, to_ts)
        ttl = 25
    with _ov_lock:
        hit = _ov_cache.get(key)
        if hit and now - hit[0] < ttl:
            return hit[1]
    payload = build_insights(tab, from_ts, to_ts)
    if os.path.exists(STATUS):
        try:
            payload["status"] = json.load(open(STATUS))
        except Exception:
            pass
    with _ov_lock:
        _ov_cache[key] = (now, payload)
        if len(_ov_cache) > 64:
            for k in sorted(_ov_cache, key=lambda k: _ov_cache[k][0])[:16]:
                _ov_cache.pop(k, None)
    return payload


HERE = os.path.dirname(os.path.abspath(__file__))

LOGIN_FAILS = {}
LOGIN_FAIL_LOCK = threading.Lock()
LOGIN_MAX_FAILS = 5
LOGIN_PEER_MAX_FAILS = 20
LOGIN_WINDOW = 600


def _auth_on():
    return not DEMO and argus_auth.is_enabled(DATA)


def _login_keys(ip, peer):
    """Throttle both the derived client address and the connecting peer.

    The peer cap stops a spoofed X-Forwarded-For chain from creating unlimited
    buckets when ARGUS runs behind a trusted local proxy.
    """
    pk = peer or ip
    return [("ip:" + str(ip), LOGIN_MAX_FAILS), ("peer:" + str(pk), LOGIN_PEER_MAX_FAILS)]


def _login_blocked(ip, peer=None):
    now = time.time()
    with LOGIN_FAIL_LOCK:
        for key, limit in _login_keys(ip, peer):
            arr = [t for t in LOGIN_FAILS.get(key, []) if now - t < LOGIN_WINDOW]
            if arr:
                LOGIN_FAILS[key] = arr
            else:
                LOGIN_FAILS.pop(key, None)
            if len(arr) >= limit:
                return True, max(1, int(LOGIN_WINDOW - (now - arr[0])))
        return False, 0


def _login_record_fail(ip, peer=None):
    """Record a failed login for both keys and keep the failure table bounded."""
    now = time.time()
    with LOGIN_FAIL_LOCK:
        for key, limit in _login_keys(ip, peer):
            arr = [t for t in LOGIN_FAILS.get(key, []) if now - t < LOGIN_WINDOW]
            arr.append(now)
            LOGIN_FAILS[key] = arr[-limit:]
        if len(LOGIN_FAILS) > 4096:
            stale = [k for k, v in LOGIN_FAILS.items() if not v or now - v[-1] >= LOGIN_WINDOW]
            for k in stale[:2048]:
                LOGIN_FAILS.pop(k, None)
            if len(LOGIN_FAILS) > 4096:
                for k in list(LOGIN_FAILS)[:len(LOGIN_FAILS) - 4096]:
                    LOGIN_FAILS.pop(k, None)


def _login_clear(ip, peer=None):
    with LOGIN_FAIL_LOCK:
        for key, _limit in _login_keys(ip, peer):
            LOGIN_FAILS.pop(key, None)


def _login_page(error="", username="", status=200):
    try:
        html = open(os.path.join(HERE, "login.html"), encoding="utf-8").read()
    except Exception:
        html = "<!doctype html><title>ARGUS login</title><form method=post action=/login><input name=username><input name=password type=password><button>Sign in</button></form>"
    html = html.replace("{{ERROR}}", html_lib.escape(str(error or "")))
    html = html.replace("{{ERROR_HIDDEN}}", "" if error else "hidden")
    html = html.replace("{{USERNAME}}", html_lib.escape(str(username or "")))
    return status, html.encode("utf-8"), "text/html; charset=utf-8"


PUSH_MAX_DECOMPRESSED = 256 * 1024 * 1024


def _gunzip_capped(raw, max_bytes=PUSH_MAX_DECOMPRESSED):
    """Decompress a gzip push bundle without letting a gzip bomb exhaust memory."""
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as gz:
            out = gz.read(max_bytes + 1)
    except Exception as e:
        raise ValueError("invalid gzip push bundle: %s" % e)
    if len(out) > max_bytes:
        raise ValueError("push bundle is too large after decompression")
    return out


class Handler(BaseHTTPRequestHandler):
    timeout = 30  # drop slow/stalled clients instead of holding a thread forever

    def log_message(self, fmt, *args):
        pass

    def _err(self, e, limit=300):
        """API error text: short in normal mode, full traceback with ARGUS_DEBUG=1."""
        if DEBUG:
            log.exception("API %s failed", self.path)
            return traceback.format_exc()
        return str(e)[:limit]

    def _host_ok(self):
        return _host_allowed(self.headers.get("Host") or "")

    def _same_origin_ok(self):
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            return True
        if origin.lower() == "null":
            return False
        try:
            u = urllib.parse.urlsplit(origin)
            if u.scheme not in ("http", "https"):
                return False
            oh = (u.hostname or "").lower().rstrip(".") or None
            op = u.port
        except Exception:
            return False
        hh, hp = _parse_hostport(self.headers.get("Host") or "")
        if not oh or not hh:
            return False
        if oh != hh:
            # A plain HTTP/HTTPS reverse proxy may rewrite Host to its upstream address
            # (localhost / private IP / container name). Accept that browser same-origin
            # request when the Origin host itself is an allowed ARGUS host.
            local_target = (hh == "localhost" or "." not in hh)
            if not local_target:
                try:
                    _ip = ipaddress.ip_address(hh)
                    local_target = _ip.is_loopback or _ip.is_private or _ip.is_link_local
                except Exception:
                    local_target = False
            if not (local_target and _host_allowed(oh)):
                return False
            return True
        if op is not None and hp is not None and op != hp:
            return False
        if op is not None and hp is None and op not in (80, 443):
            return False
        if hp is not None and op is None and hp not in (80, 443):
            return False
        return True

    def _require_json_post(self):
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            self._send(415, b'{"ok":false,"error":"Content-Type must be application/json"}', "application/json")
            return False
        sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sfs and sfs not in ("same-origin", "none"):
            self._send(403, b'{"ok":false,"error":"cross-site request blocked"}', "application/json")
            return False
        if not self._same_origin_ok():
            self._send(403, b'{"ok":false,"error":"origin not allowed"}', "application/json")
            return False
        return True

    def _gate_cookie_ok_header(self):
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            name, sep, val = part.strip().partition("=")
            if name == TURNSTILE_COOKIE and sep:
                return _gate_cookie_ok(val)
        return not TURNSTILE_ENABLED

    def _https_request(self):
        proto = (self.headers.get("X-Forwarded-Proto") or "").strip().lower()
        visitor = (self.headers.get("CF-Visitor") or "").lower()
        return proto == "https" or "https" in visitor

    def _session_cookie_val(self):
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            name, sep, val = part.strip().partition("=")
            if name == argus_auth.SESSION_COOKIE and sep:
                return val.strip()
        return ""

    def _session_ok(self):
        if not _auth_on():
            return True
        return argus_auth.verify_session(DATA, self._session_cookie_val())

    def _session_cookie_header(self, value, max_age):
        parts = ["%s=%s" % (argus_auth.SESSION_COOKIE, value), "Path=/", "HttpOnly",
                 "SameSite=Strict", "Max-Age=%d" % int(max_age)]
        if self._https_request():
            parts.append("Secure")
        return "; ".join(parts)

    def _clear_session_cookie_header(self):
        return self._session_cookie_header("", 0)

    def _send_login(self, error="", username="", status=200):
        code, body, ctype = _login_page(error, username, status)
        self._send(code, body, ctype)

    def _handle_login(self):
        if not _auth_on():
            self._redirect("/")
            return
        if self._session_ok():
            self._redirect("/")
            return
        sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        origin = (self.headers.get("Origin") or "").strip()
        # Referrer-Policy: no-referrer makes browsers send Origin: null on the
        # same-origin login form POST; trust Sec-Fetch-Site same-origin/none then.
        same_origin = self._same_origin_ok() or (origin.lower() == "null" and sfs in ("same-origin", "none"))
        if (sfs and sfs not in ("same-origin", "none")) or not same_origin:
            self._send_login("Cross-site request blocked.", "", 403)
            return
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            n = 0
        if n <= 0 or n > 16 * 1024:
            self._send_login("Enter your username and password.", "", 400)
            return
        raw = self.rfile.read(n)
        try:
            form = urllib.parse.parse_qs(raw.decode("utf-8", "replace"))
            username = (form.get("username") or [""])[0].strip()
            password = (form.get("password") or [""])[0]
        except Exception:
            self._send_login("Enter your username and password.", "", 400)
            return
        ip, peer = self._client_ips()
        blocked, retry = _login_blocked(ip, peer)
        if blocked:
            self._send_login("Too many sign-in attempts. Try again in %d minutes." % max(1, (retry + 59) // 60), username, 429)
            return
        if not username or not password:
            self._send_login("Enter your username and password.", username, 400)
            return
        if not argus_auth.authenticate(DATA, username, password):
            _login_record_fail(ip, peer)
            self._send_login("Incorrect username or password.", username, 401)
            return
        _login_clear(ip, peer)
        token = argus_auth.make_session(DATA, username)
        self.send_response(303)
        self.send_header("Location", "/")
        self.send_header("Set-Cookie", self._session_cookie_header(token, argus_auth.SESSION_TTL))
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self._security_headers()
        self.end_headers()

    def _send_gate(self, error="", status=403):
        self._send(status, _turnstile_gate_html(error).encode("utf-8"), "text/html; charset=utf-8")

    def _redirect(self, location, status=303):
        self.send_response(status)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self._security_headers()
        self.end_headers()

    def _handle_turnstile_gate(self):
        if not TURNSTILE_ENABLED:
            self._send(404, b"not found", "text/plain")
            return
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            n = 0
        if n <= 0 or n > 64 * 1024:
            self._send_gate("Please complete the human verification challenge.", 400)
            return
        raw = self.rfile.read(n)
        try:
            form = urllib.parse.parse_qs(raw.decode("utf-8", "replace"))
            token = (form.get("cf-turnstile-response") or [""])[0].strip()
        except Exception:
            token = ""
        if not token:
            self._send_gate("Please complete the human verification challenge.", 400)
            return
        ip, _peer = self._client_ips()
        ok, err = _turnstile_verify(token, ip)
        if not ok:
            log.warning("turnstile gate rejected: %s", err)
            self._send_gate("Verification failed. Please try again.", 403)
            return
        exp = int(time.time()) + TURNSTILE_TTL
        cookie = "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax" % (
            TURNSTILE_COOKIE, _gate_cookie_value(exp), TURNSTILE_TTL)
        proto = (self.headers.get("X-Forwarded-Proto") or "").strip().lower()
        visitor = (self.headers.get("CF-Visitor") or "").lower()
        if proto == "https" or "https" in visitor:
            cookie += "; Secure"
        self.send_response(303)
        self.send_header("Location", "/")
        self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self._security_headers()
        self.end_headers()

    def _security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Security-Policy", CSP_POLICY)

    def _send(self, code, body: bytes, ctype, extra_headers=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._security_headers()
        for hk, hv in (extra_headers or []):
            self.send_header(hk, hv)
        self.end_headers()
        self.wfile.write(body)

    def _client_ips(self):
        """Return (client_ip, peer_ip), trusting only the last proxy hop.

        Only a trusted proxy's X-Forwarded-For is considered, and the chain is
        read from the right so a client-supplied leftmost value cannot spoof the
        address used for login throttling and tailnet checks.
        """
        peer = (self.client_address[0] if self.client_address else "") or ""
        if peer.startswith("::ffff:"):
            peer = peer[7:]
        ip = peer
        xff = self.headers.get("X-Forwarded-For", "") if self.headers else ""
        if xff and _ip_in_nets(peer, TRUSTED_PROXY_NETS):
            hops = [h.strip().split("%")[0] for h in xff.split(",") if h.strip()]
            for hop in reversed(hops):
                try:
                    ipaddress.ip_address(hop)
                except ValueError:
                    continue
                if not _ip_in_nets(hop, TRUSTED_PROXY_NETS):
                    ip = hop
                    break
        return ip, peer

    def _guard_ok(self):
        if not TAILNET_ONLY:
            return True
        ip, peer = self._client_ips()
        if _ip_in_nets(peer, TAILNET_LOOPBACK_NETS) or _ip_in_nets(ip, TAILNET_ALLOW_NETS):
            return True
        body = json.dumps({"error": "ARGUS is restricted to the tailnet",
                           "hint": "Open this page over Tailscale, or add your network to ARGUS_TAILNET_ALLOW"}).encode()
        self._send(403, body, "application/json")
        return False

    def _handle_mcp(self):
        """Bearer-authenticated MCP JSON-RPC endpoint (Streamable HTTP, JSON responses)."""
        if DEMO:
            self._send(403, b'{"error":"MCP is not available in demo mode"}', "application/json")
            return
        if not mcp_service.load_config(DATA).get("enabled"):
            self._send(404, b'{"error":"MCP is not enabled"}', "application/json")
            return
        auth = (self.headers.get("Authorization") or "").strip()
        raw = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        ip, _peer = self._client_ips()
        tok = mcp_service.authenticate(STORE_PATH, raw, ip) if raw else None
        if not tok:
            self._send(401, b'{"error":"invalid or missing MCP bearer token"}', "application/json",
                       extra_headers=[("WWW-Authenticate", 'Bearer realm="argus-mcp"')])
            return
        wait = mcp_service.rate_check(tok["id"])
        if wait:
            self._send(429, b'{"error":"rate limit exceeded"}', "application/json",
                       extra_headers=[("Retry-After", str(wait))])
            return
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            self._send(400, b'{"error":"bad Content-Length"}', "application/json")
            return
        if n < 0 or n > 1024 * 1024:
            self._send(413, b'{"error":"MCP request body too large"}', "application/json")
            return
        try:
            body = self.rfile.read(n).decode("utf-8") if n else ""
            payload = json.loads(body)
        except Exception:
            self._send(400, json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}).encode(),
                       "application/json")
            return
        t0 = time.time()
        method = str((payload or {}).get("method") or "") if isinstance(payload, dict) else ""
        params = (payload or {}).get("params") if isinstance(payload, dict) and isinstance((payload or {}).get("params"), dict) else {}
        tool = str(params.get("name") or "") if method == "tools/call" else ""
        tool_args = params.get("arguments") if method == "tools/call" and isinstance(params.get("arguments"), dict) else {}
        resp = mcp_service.handle_rpc(payload, tok, MCP_TOOLS, mcp_dispatch, APP_VERSION)
        dur = int((time.time() - t0) * 1000)
        ok, err = True, ""
        if isinstance(resp, dict) and resp.get("error"):
            ok = False; err = str((resp.get("error") or {}).get("message") or "")
        elif isinstance(resp, dict) and isinstance(resp.get("result"), dict) and resp["result"].get("isError"):
            ok = False; err = "tool error"
        mcp_service.audit(STORE_PATH, tok, method, tool, tool_args, ok, dur, err, ip)
        if resp is None:
            self._send(202, b"", "application/json")
            return
        self._send(200, json.dumps(resp).encode("utf-8"), "application/json")

    def _viewer(self):
        ip, peer = self._client_ips()
        out = {"ip": ip, "guard": TAILNET_ONLY}
        if _ip_in_nets(peer, TAILNET_LOOPBACK_NETS):
            login = (self.headers.get("Tailscale-User-Login") or "").strip()
            name = (self.headers.get("Tailscale-User-Name") or "").strip()
            if login or name:
                out.update(login=login, name=name or login, source="tailscale-serve")
        if not out.get("name"):
            tn = tailnet_for_ip(ip)
            if tn:
                out.update(name=tn.get("hostname") or tn.get("dns_name") or ip,
                           dns_name=tn.get("dns_name") or "", source="tailnet", online=tn.get("online"))
            elif ip in ("127.0.0.1", "::1"):
                out.update(name="local", source="loopback")
            else:
                out.update(name=ip, source="allowed" if _ip_in_nets(ip, TAILNET_ALLOW_NETS) else "direct")
        return out

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        path = u.path
        if not self._host_ok():
            self._send(400, b'{"error":"invalid host"}', "application/json")
            return
        if path != "/healthz" and not self._guard_ok():
            return
        if TURNSTILE_ENABLED and path == "/gate":
            if self._gate_cookie_ok_header():
                self._redirect("/")
            else:
                self._send_gate("", 200)
            return
        if TURNSTILE_ENABLED and path != "/healthz" and not self._gate_cookie_ok_header():
            if path.startswith("/api/"):
                self._send(403, b'{"ok":false,"error":"human verification required"}', "application/json")
            else:
                self._send_gate("", 403)
            return
        if path == "/login":
            if not _auth_on() or self._session_ok():
                self._redirect("/")
            else:
                self._send_login("", "", 200)
            return
        if _auth_on() and path != "/healthz" and not self._session_ok():
            if path.startswith("/api/"):
                self._send(401, b'{"ok":false,"error":"login required"}', "application/json")
            else:
                self._redirect("/login")
            return
        if path in ("/", "/index.html"):
            body = open(os.path.join(HERE, "index.html"), "rb").read()
            self._send(200, body, "text/html; charset=utf-8")
        elif path == "/world.js":
            body = open(os.path.join(HERE, "world.js"), "rb").read()
            self._send(200, body, "application/javascript; charset=utf-8")
        elif path == "/api/auth":
            enabled = _auth_on()
            cfg = argus_auth.load(DATA)
            self._send(200, json.dumps({"ok": True, "enabled": enabled,
                                        "username": cfg.get("username", "") if enabled else "",
                                        "logged_in": bool(self._session_ok()) if enabled else True,
                                        "min_strength": argus_auth.MIN_STRENGTH}).encode(), "application/json")
        elif path == "/api/overview":
            try:
                qs = urllib.parse.parse_qs(u.query)
                from_ts = int(qs["from"][0]) if qs.get("from") and qs["from"][0] else None
                to_ts = int(qs["to"][0]) if qs.get("to") and qs["to"][0] else None
            except (ValueError, KeyError):
                self._send(400, b'{"error":"bad from/to"}', "application/json")
                return
            if _bad_range(from_ts, to_ts):
                self._send(400, b'{"error":"bad from/to"}', "application/json")
                return
            try:
                ov = get_overview(from_ts, to_ts)
            except Exception as e:
                self._send(500, json.dumps({"error": self._err(e)}).encode(), "application/json")
                return
            if ov.get("error") == "store not ready":
                self._send(503, b'{"error":"collecting"}', "application/json")
                return
            ov = dict(ov)
            ov["viewer"] = self._viewer()
            self._send(200, json.dumps(ov).encode(), "application/json")
        elif path == "/api/insights":
            try:
                qs = urllib.parse.parse_qs(u.query)
                tab = (qs.get("tab") or ["traffic"])[0]
                from_ts = int(qs["from"][0]) if qs.get("from") and qs["from"][0] else None
                to_ts = int(qs["to"][0]) if qs.get("to") and qs["to"][0] else None
            except (ValueError, KeyError):
                self._send(400, b'{"error":"bad params"}', "application/json")
                return
            if _bad_range(from_ts, to_ts):
                self._send(400, b'{"error":"bad params"}', "application/json")
                return
            try:
                payload = get_insights(tab, from_ts, to_ts)
            except Exception as e:
                self._send(500, json.dumps({"error": self._err(e)}).encode(), "application/json")
                return
            if payload.get("error") == "store not ready":
                self._send(503, b'{"error":"collecting"}', "application/json")
                return
            if payload.get("error"):
                self._send(400, json.dumps(payload).encode(), "application/json")
                return
            payload = dict(payload)
            payload["viewer"] = self._viewer()
            self._send(200, json.dumps(payload).encode(), "application/json")
        elif path == "/api/dns":
            try:
                qs = urllib.parse.parse_qs(u.query)
                try:
                    from_ts = int(qs["from"][0]) if qs.get("from") and qs["from"][0] else None
                    to_ts = int(qs["to"][0]) if qs.get("to") and qs["to"][0] else None
                    limit = int((qs.get("limit") or ["100"])[0])
                except (ValueError, KeyError):
                    self._send(400, b'{"error":"bad params"}', "application/json")
                    return
                if _bad_range(from_ts, to_ts):
                    self._send(400, b'{"error":"bad params"}', "application/json")
                    return
                self._send(200, json.dumps(dns_service.payload(
                    DATA, search=(qs.get("search") or [""])[0], client=(qs.get("client") or [""])[0],
                    verdict=(qs.get("verdict") or [""])[0], limit=limit, from_ts=from_ts, to_ts=to_ts,
                    client_names=dns_client_names())).encode(), "application/json")
            except Exception as e:
                self._send(500, json.dumps({"error": self._err(e)}).encode(), "application/json")
        elif path == "/api/crowdsec":
            try:
                qs = urllib.parse.parse_qs(u.query)
                self._send(200, json.dumps(crowdsec_service.payload(
                    DATA, search=(qs.get("search") or [""])[0], scope=(qs.get("scope") or [""])[0],
                    limit=int((qs.get("limit") or ["200"])[0]))).encode(), "application/json")
            except Exception as e:
                self._send(500, json.dumps({"error": self._err(e)}).encode(), "application/json")
        elif path == "/api/crowdsec/feed":
            try:
                qs = urllib.parse.parse_qs(u.query)
                if (qs.get("latest") or ["0"])[0] in ("1", "true", "yes"):
                    self._send(200, json.dumps({"latest_id": crowdsec_latest_event_id()}).encode(), "application/json")
                    return
                since = int((qs.get("since") or ["0"])[0])
                limit = int((qs.get("limit") or ["500"])[0])
                lines = "".join(json.dumps(row, separators=(",", ":")) + "\n"
                                for row in crowdsec_feed(since, limit))
                self._send(200, lines.encode("utf-8"), "application/x-ndjson")
            except Exception as e:
                self._send(400, json.dumps({"error": self._err(e)}).encode(), "application/json")
        elif path == "/api/config":
            try:
                payload = config_payload()
            except Exception as e:
                self._send(500, json.dumps({"ok": False, "error": self._err(e)}).encode(), "application/json")
                return
            payload = dict(payload)
            payload["viewer"] = self._viewer()
            self._send(200, json.dumps(payload).encode(), "application/json")
        elif path == "/api/alerts":
            try:
                payload = {"ok": True, "config": _notify_public(), "channel_defs": CHANNEL_DEFS,
                           "rule_defs": RULE_DEFS, "log": _alert_recent_log(80)}
            except Exception as e:
                self._send(500, json.dumps({"ok": False, "error": self._err(e)}).encode(), "application/json")
                return
            self._send(200, json.dumps(payload).encode(), "application/json")
        elif path == "/api/mcp":
            try:
                payload = {"ok": True, "mcp": mcp_public_state()}
            except Exception as e:
                self._send(500, json.dumps({"ok": False, "error": self._err(e)}).encode(), "application/json")
                return
            self._send(200, json.dumps(payload).encode(), "application/json")
        elif path == "/api/push/setup.sh":
            if DEMO:
                self._send(403, b'{"ok":false,"error":"demo mode is read-only"}', "application/json")
                return
            arm = read_arm()
            if not arm or arm.get("kind") != "install" or not arm.get("url") or not arm.get("token"):
                self._send(403, b"Installer not armed. Open ARGUS > Setup, choose 'Router pushes to ARGUS' and press 'Prepare install command' (the command is valid for 15 minutes).\n", "text/plain")
                return
            self._send(200, push_setup_script(arm).encode(), "text/plain; charset=utf-8")
        elif path == "/api/push/uninstall.sh":
            if DEMO:
                self._send(403, b'{"ok":false,"error":"demo mode is read-only"}', "application/json")
                return
            arm = read_arm()
            if not arm or arm.get("kind") != "uninstall":
                self._send(403, b"Uninstaller not armed. Open ARGUS > Setup and press 'Prepare uninstall command'.\n", "text/plain")
                return
            self._send(200, push_uninstall_script().encode(), "text/plain; charset=utf-8")
        elif path == "/api/investigate":
            qs = urllib.parse.parse_qs(u.query)
            q = (qs.get("q") or [""])[0]
            try:
                payload = investigate(q)
            except Exception as e:
                self._send(500, json.dumps({"error": self._err(e)}).encode(), "application/json")
                return
            if payload.get("error") == "store not ready":
                self._send(503, json.dumps(payload).encode(), "application/json")
                return
            if payload.get("error"):
                self._send(400, json.dumps(payload).encode(), "application/json")
                return
            self._send(200, json.dumps(payload).encode(), "application/json")
        elif path == "/api/export":
            qs = urllib.parse.parse_qs(u.query)
            ds = (qs.get("dataset") or [""])[0]
            fmt = (qs.get("format") or ["csv"])[0].lower()
            try:
                f_ts = int(qs["from"][0]) if qs.get("from") and qs["from"][0] else None
                t_ts = int(qs["to"][0]) if qs.get("to") and qs["to"][0] else None
            except Exception:
                self._send(400, b'{"error":"bad from/to"}', "application/json")
                return
            if _bad_range(f_ts, t_ts):
                self._send(400, b'{"error":"bad from/to"}', "application/json")
                return
            if fmt not in ("csv", "json"):
                self._send(400, b'{"error":"format must be csv or json"}', "application/json")
                return
            try:
                fname, ctype, body = export_dataset(ds, fmt, f_ts, t_ts)
            except ValueError as e:
                self._send(400, json.dumps({"error": str(e)}).encode(), "application/json")
                return
            except Exception as e:
                self._send(500, json.dumps({"error": self._err(e)}).encode(), "application/json")
                return
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Disposition", 'attachment; filename="%s"' % fname)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self._security_headers()
            self.end_headers()
            self.wfile.write(body)
        elif path == "/healthz":
            self._send(200, b"ok", "text/plain")
        else:
            self._send(404, b"not found", "text/plain")

    def _handle_push_tailnet(self):
        tok = (self.headers.get("X-Argus-Token") or "").strip()
        exp = cfg().get("push_token") or ""
        if not exp or not secrets.compare_digest(tok, exp):
            self._send(403, b'{"ok":false,"error":"bad token"}', "application/json")
            return
        if cfg().get("connection_mode") != "push":
            self._send(409, b'{"ok":false,"error":"push mode is not enabled in ARGUS"}', "application/json")
            return
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            n = 0
        if n <= 0 or n > 4 * 1024 * 1024:
            self._send(413, b'{"ok":false,"error":"payload must be 1 byte to 4 MB"}', "application/json")
            return
        raw = self.rfile.read(n)
        try:
            data = json.loads(raw.decode("utf-8", "replace"))
            clean = _tailscale_sanitize(data)  # validate and drop keys/user IDs/emails before queueing
        except Exception as e:
            self._send(400, json.dumps({"ok": False, "error": self._err(e, 200)}).encode(), "application/json")
            return
        try:
            os.makedirs(PUSH_INBOX, exist_ok=True)
            fn = os.path.join(PUSH_INBOX, "%d_%s.tailnet" % (int(time.time()), secrets.token_hex(8)))
            atomic_write(fn, json.dumps(clean).encode())
            _wake.set()
        except Exception as e:
            self._send(500, json.dumps({"ok": False, "error": self._err(e, 200)}).encode(), "application/json")
            return
        self._send(200, b'{"ok":true}', "application/json")

    def _handle_push_ingest(self):
        tok = (self.headers.get("X-Argus-Token") or "").strip()
        exp = cfg().get("push_token") or ""
        if not exp or not secrets.compare_digest(tok, exp):
            self._send(403, b'{"ok":false,"error":"bad token"}', "application/json")
            return
        if cfg().get("connection_mode") != "push":
            self._send(409, b'{"ok":false,"error":"push mode is not enabled in ARGUS"}', "application/json")
            return
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            n = 0
        if n <= 0 or n > 64 * 1024 * 1024:
            self._send(413, b'{"ok":false,"error":"payload must be 1 byte to 64 MB"}', "application/json")
            return
        raw = self.rfile.read(n)
        try:
            if raw[:2] == b"\x1f\x8b":
                raw = _gunzip_capped(raw, PUSH_MAX_DECOMPRESSED)
            if len(raw) > PUSH_MAX_DECOMPRESSED or not raw.startswith(b"#ARGUS-PUSH 1\n"):
                raise ValueError("not an ARGUS push bundle")
        except Exception as e:
            self._send(400, json.dumps({"ok": False, "error": self._err(e, 200)}).encode(), "application/json")
            return
        try:
            os.makedirs(PUSH_INBOX, exist_ok=True)
            fn = os.path.join(PUSH_INBOX, "%d_%s.bundle" % (int(time.time()), secrets.token_hex(8)))
            atomic_write(fn, raw)
            _wake.set()
        except Exception as e:
            self._send(500, json.dumps({"ok": False, "error": self._err(e, 200)}).encode(), "application/json")
            return
        self._send(200, b'{"ok":true}', "application/json")

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        path = u.path
        if not self._host_ok():
            self._send(400, b'{"ok":false,"error":"invalid host"}', "application/json")
            return
        if not self._guard_ok():
            return
        if path == "/mcp":
            self._handle_mcp()
            return
        if TURNSTILE_ENABLED and path == "/gate":
            self._handle_turnstile_gate()
            return
        if TURNSTILE_ENABLED and path not in ("/api/push/ingest", "/api/push/tailnet") and not self._gate_cookie_ok_header():
            if path.startswith("/api/"):
                self._send(403, b'{"ok":false,"error":"human verification required"}', "application/json")
            else:
                self._send_gate("", 403)
            return
        if DEMO:
            self._send(403, b'{"ok":false,"error":"demo mode is read-only"}', "application/json")
            return
        if path == "/login":
            self._handle_login()
            return
        if path == "/api/push/ingest":
            self._handle_push_ingest()
            return
        if path == "/api/push/tailnet":
            self._handle_push_tailnet()
            return
        if _auth_on() and not self._session_ok():
            self._send(401, b'{"ok":false,"error":"login required"}', "application/json")
            return
        if not self._require_json_post():
            return
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            self._send(400, b'{"ok":false,"error":"bad Content-Length"}', "application/json")
            return
        if n < 0 or n > MAX_JSON_BODY:
            self._send(413, b'{"ok":false,"error":"request body too large"}', "application/json")
            return
        try:
            data = json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
            if not isinstance(data, dict):
                raise ValueError("bad body")
        except Exception:
            self._send(400, b'{"ok":false,"error":"bad JSON body"}', "application/json")
            return
        if path == "/api/auth":
            action = str(data.get("action") or "").strip()
            if action == "enable":
                if _auth_on():
                    self._send(400, b'{"ok":false,"error":"Login is already enabled"}', "application/json")
                    return
                cfg, err = argus_auth.enable(DATA, data.get("username"), data.get("password"), data.get("confirm"))
                if err:
                    self._send(400, json.dumps({"ok": False, "error": err}).encode(), "application/json")
                    return
                self._send(200, json.dumps({"ok": True, "enabled": True, "username": cfg.get("username"),
                                            "redirect": "/login"}).encode(), "application/json")
                return
            if action in ("disable", "change_password"):
                if not _auth_on():
                    self._send(400, b'{"ok":false,"error":"Login is not enabled"}', "application/json")
                    return
                if action == "disable":
                    ok, err = argus_auth.disable(DATA, data.get("current_password"))
                else:
                    ok, err = argus_auth.change_password(DATA, data.get("current_password"),
                                                         data.get("new_password"), data.get("confirm"))
                if not ok:
                    self._send(400, json.dumps({"ok": False, "error": err}).encode(), "application/json")
                    return
                payload = {"ok": True, "enabled": action != "disable"}
                if action == "change_password":
                    payload["redirect"] = "/login"
                self._send(200, json.dumps(payload).encode(), "application/json",
                           extra_headers=[("Set-Cookie", self._clear_session_cookie_header())])
                return
            self._send(400, b'{"ok":false,"error":"unknown auth action"}', "application/json")
            return
        if path == "/api/logout":
            self._send(200, b'{"ok":true}', "application/json",
                       extra_headers=[("Set-Cookie", self._clear_session_cookie_header())])
            return
        if path == "/api/mcp/config":
            patchd = data.get("config") if isinstance(data.get("config"), dict) else data
            try:
                saved = mcp_service.save_config(DATA, {"enabled": patchd.get("enabled")})
                self._send(200, json.dumps({"ok": True, "mcp": mcp_public_state()}).encode(), "application/json")
            except Exception as e:
                self._send(500, json.dumps({"ok": False, "error": self._err(e)}).encode(), "application/json")
            return
        if path == "/api/mcp/tokens":
            try:
                newtok = mcp_service.create_token(DATA, STORE_PATH, data.get("label"), data.get("scope", "read"))
            except Exception as e:
                self._send(400, json.dumps({"ok": False, "error": self._err(e)}).encode(), "application/json")
                return
            self._send(200, json.dumps({"ok": True, "token": newtok["token"], "token_info": {k: v for k, v in newtok.items() if k != "token"},
                                        "mcp": mcp_public_state()}).encode(), "application/json")
            return
        if path == "/api/mcp/tokens/revoke":
            ok = mcp_service.revoke_token(STORE_PATH, data.get("id"))
            self._send(200, json.dumps({"ok": bool(ok), "mcp": mcp_public_state()}).encode(), "application/json")
            return
        if path == "/api/dns/config":
            patchd = data.get("config") if isinstance(data.get("config"), dict) else data
            newcfg, err = dns_service.save_config(DATA, patchd)
            if err:
                self._send(400, json.dumps({"ok": False, "error": err}).encode(), "application/json")
                return
            self._send(200, json.dumps({"ok": True, "dns": dns_service.public_state(DATA)}).encode(), "application/json")
            return
        if path == "/api/dns/test":
            draft = data.get("config") if isinstance(data.get("config"), dict) else data
            self._send(200, json.dumps(dns_service.test_connection(DATA, draft)).encode(), "application/json")
            return
        if path == "/api/dns/refresh":
            self._send(200, json.dumps(dns_service.poll_once(DATA, force=True)).encode(), "application/json")
            return
        if path == "/api/crowdsec/config":
            patchd = data.get("config") if isinstance(data.get("config"), dict) else data
            newcfg, err = crowdsec_service.save_config(DATA, patchd)
            if err:
                self._send(400, json.dumps({"ok": False, "error": err}).encode(), "application/json")
                return
            self._send(200, json.dumps({"ok": True, "crowdsec": crowdsec_service.public_state(DATA)}).encode(), "application/json")
            return
        if path == "/api/crowdsec/test":
            draft = data.get("config") if isinstance(data.get("config"), dict) else data
            self._send(200, json.dumps(crowdsec_service.test_connection(DATA, draft)).encode(), "application/json")
            return
        if path == "/api/crowdsec/refresh":
            self._send(200, json.dumps(crowdsec_service.poll_once(DATA, force=True)).encode(), "application/json")
            return
        if path == "/api/alerts":
            patchd = data.get("config") if isinstance(data.get("config"), dict) else data
            try:
                merged, err = _notify_apply(patchd)
            except Exception as e:
                self._send(500, json.dumps({"ok": False, "error": self._err(e)}).encode(), "application/json")
                return
            if err:
                self._send(400, json.dumps({"ok": False, "error": err}).encode(), "application/json")
                return
            self._send(200, json.dumps({"ok": True, "config": _notify_public(merged), "channel_defs": CHANNEL_DEFS,
                                        "rule_defs": RULE_DEFS, "log": _alert_recent_log(80)}).encode(), "application/json")
        elif path == "/api/alerts/test":
            cid = str(data.get("channel") or "").strip()
            draft = data.get("channel_config") if isinstance(data.get("channel_config"), dict) else None
            try:
                ok, msg = notify_test_channel(cid, draft)
            except Exception as e:
                self._send(500, json.dumps({"ok": False, "error": self._err(e)}).encode(), "application/json")
                return
            self._send(200, json.dumps({"ok": bool(ok), "message": msg, "log": _alert_recent_log(80)}).encode(), "application/json")
        elif path == "/api/config":
            patchd = data.get("config") if isinstance(data.get("config"), dict) else data
            if isinstance(patchd, dict):
                patchd = {k: v for k, v in patchd.items() if k != "push_token"}  # internal secret: never client-settable
            newcfg, err = save_config(patchd)
            if err:
                self._send(400, json.dumps({"ok": False, "error": err}).encode(), "application/json")
                return
            apply_runtime_config(patchd, newcfg)
            payload = {"ok": True}
            payload.update(config_payload())
            payload["viewer"] = self._viewer()
            self._send(200, json.dumps(payload).encode(), "application/json")
        elif path == "/api/config/test":
            cand = data.get("config") if isinstance(data.get("config"), dict) else data
            clean, err = validate_config(cand)
            if err:
                self._send(200, json.dumps({"ok": False, "error": err}).encode(), "application/json")
                return
            try:
                res = probe_router(clean)
            except Exception as e:
                res = {"ok": False, "error": self._err(e), "ms": 0}
            self._send(200, json.dumps(res).encode(), "application/json")
        elif path == "/api/config/key":
            text = str(data.get("key") or "").strip()
            if not text or "PRIVATE KEY-----" not in text or len(text) > 16384:
                self._send(400, json.dumps({"ok": False, "error": "Paste an unencrypted OpenSSH private key (PEM/OpenSSH format)"}).encode(), "application/json")
                return
            keytxt = text if text.endswith("\n") else text + "\n"
            out_path = os.path.join(DATA, "ssh_key")
            tmp = out_path + ".tmp"
            try:
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as fh:
                    fh.write(keytxt)
                os.chmod(tmp, 0o600)
                chk = subprocess.run(["ssh-keygen", "-y", "-f", tmp, "-P", ""], capture_output=True, timeout=10)
                if chk.returncode != 0:
                    try:
                        os.remove(tmp)
                    except Exception:
                        pass
                    self._send(400, json.dumps({"ok": False, "error": "Key rejected: it must be an unencrypted OpenSSH private key that ssh-keygen can read"}).encode(), "application/json")
                    return
                os.replace(tmp, out_path)
            except Exception as e:
                self._send(500, json.dumps({"ok": False, "error": self._err(e, 200)}).encode(), "application/json")
                return
            newcfg, err = save_config({"ssh_key": out_path})
            if err:
                self._send(400, json.dumps({"ok": False, "error": err}).encode(), "application/json")
                return
            apply_runtime_config({"ssh_key": out_path})
            payload = {"ok": True, "installed": True}
            payload.update(config_payload())
            self._send(200, json.dumps(payload).encode(), "application/json")
        elif path == "/api/shodan/refresh":
            if not cfg().get("shodan_enabled"):
                self._send(400, json.dumps({"ok": False, "error": "Shodan check is disabled in Setup"}).encode(), "application/json")
                return
            try:
                maybe_shodan_check(force=True)
            except Exception as e:
                self._send(500, json.dumps({"ok": False, "error": self._err(e, 200)}).encode(), "application/json")
                return
            self._send(200, json.dumps({"ok": True, "shodan": shodan_info()}).encode(), "application/json")
        elif path == "/api/push/arm":
            kind = str(data.get("kind") or "install").strip().lower()
            if kind not in ("install", "uninstall"):
                self._send(400, json.dumps({"ok": False, "error": "kind must be install or uninstall"}).encode(), "application/json")
                return
            url = str(data.get("url") or cfg().get("push_url") or "").strip().rstrip("/")
            if kind == "install":
                clean, err = validate_config({"push_url": url})
                if err or not url:
                    self._send(400, json.dumps({"ok": False, "error": err or "Enter the full http(s) address the router will push to"}).encode(), "application/json")
                    return
                url = clean["push_url"]
                newcfg, err = save_config({"push_url": url})
                if err:
                    self._send(400, json.dumps({"ok": False, "error": err}).encode(), "application/json")
                    return
            arm = arm_push(kind, url)
            script = "setup.sh" if kind == "install" else "uninstall.sh"
            payload = {"ok": True, "kind": kind, "expires_in": max(0, int(arm["until"] - time.time())),
                       "command": 'curl -fsSL "%s/api/push/%s" | sh' % (url, script)}
            payload.update(config_payload())
            self._send(200, json.dumps(payload).encode(), "application/json")
        elif path == "/api/maintenance/purge":
            try:
                days = int(data.get("older_than_days"))
            except Exception:
                days = 0
            if days < 1 or days > 3650:
                self._send(400, json.dumps({"ok": False, "error": "older_than_days must be between 1 and 3650"}).encode(), "application/json")
                return
            cutoff = int(time.time()) - days * DAY
            try:
                res = purge_before(STORE_PATH, cutoff)
            except Exception as e:
                self._send(500, json.dumps({"ok": False, "error": self._err(e)}).encode(), "application/json")
                return
            with _ov_lock:
                _ov_cache.clear()
            _wake.set()
            res.update(ok=True, cutoff=cutoff, older_than_days=days,
                       bytes_freed=max(0, res["bytes_before"] - res["bytes_after"]),
                       freed_human=human_bytes(max(0, res["bytes_before"] - res["bytes_after"])),
                       db_human=human_bytes(res["bytes_after"]))
            res["storage"] = storage_info()
            self._send(200, json.dumps(res).encode(), "application/json")
        else:
            self._send(404, b"not found", "text/plain")


def _prepare_demo_data():
    if not DEMO:
        return
    os.makedirs(DATA, exist_ok=True)
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools", "build_demo_data.py")
    if os.path.isfile(script):
        subprocess.run([sys.executable, script, "--out", DATA], check=True, timeout=180)
        log.info("demo data regenerated in %s", DATA)


if __name__ == "__main__":
    logging.basicConfig(level=logging.DEBUG if DEBUG else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    if DEBUG:
        log.info("ARGUS debug mode on: tracebacks logged and returned by API errors")
    _prepare_demo_data()
    os.makedirs(DATA, exist_ok=True)
    load_config()
    threading.Thread(target=collect_loop, daemon=True).start()
    if not DEMO:
        threading.Thread(target=maybe_skynet_update_check, daemon=True).start()
        threading.Thread(target=maybe_tailmon_update_check, daemon=True).start()
        threading.Thread(target=maybe_merlin_update_check, daemon=True).start()
        threading.Thread(target=maybe_crowdsec_update_check, daemon=True).start()
    if not DEMO:
        threading.Thread(target=dns_service.poll_loop, args=(DATA,), daemon=True).start()
        threading.Thread(target=crowdsec_service.poll_loop, args=(DATA,), daemon=True).start()
        # Repeat-inbound detection: pushes alerts to CrowdSec LAPI only when
        # the user turned event push on in Setup -> CrowdSec.
        threading.Thread(target=crowdsec_service.push_loop, args=(DATA,), daemon=True).start()
    if ARGUS_UPDATE_CHECK and not DEMO:
        threading.Thread(target=maybe_argus_update_check, daemon=True).start()
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"ARGUS listening on :{PORT}" + (" (debug mode: ARGUS_DEBUG on)" if DEBUG else ""), flush=True)
    srv.serve_forever()
