"""ARGUS MCP service: token auth, audit, JSON-RPC tool dispatch and action storage.

The HTTP handler in app.py calls this module with read/write tool callbacks.
Tokens are bearer credentials; only a SHA-256 hash is stored. All MCP calls are
audited without logging token secrets. The module is standard-library only so
ARGUS stays a single zero-dependency container.
"""
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time

TOKEN_PREFIX = "argus_mcp_"
RATE_LIMIT = 120  # requests per token per 60 seconds
RATE_WINDOW = 60
MAX_AUDIT_ARGS = 500
_RATE = {}
_RATE_LOCK = threading.Lock()


def config_path(data_dir):
    return os.path.join(data_dir, "mcp.json")


def load_config(data_dir):
    try:
        with open(config_path(data_dir), encoding="utf-8") as fh:
            raw = json.load(fh)
        return raw if isinstance(raw, dict) else {"enabled": False}
    except Exception:
        return {"enabled": False}


def save_config(data_dir, cfg):
    """Persist the MCP enabled flag; string booleans like "false" are not truthy."""
    path = config_path(data_dir)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"enabled": _bool_setting(cfg.get("enabled"))}, fh)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return load_config(data_dir)


def _bool_setting(value):
    """Normalize booleans from JSON/API input without bool("false") == True."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "on", "yes")
    return bool(value)


def _has_write_scope(token):
    scopes = [s.strip() for s in str((token or {}).get("scopes") or "").split(",")]
    return "write" in scopes


def ensure_tables(store_path):
    con = sqlite3.connect(store_path, timeout=30)
    try:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS mcp_tokens (
          id TEXT PRIMARY KEY,
          label TEXT NOT NULL,
          prefix TEXT NOT NULL,
          token_hash TEXT NOT NULL,
          scopes TEXT NOT NULL DEFAULT 'read',
          created_at INTEGER NOT NULL,
          last_used_at INTEGER,
          revoked_at INTEGER,
          last_ip TEXT
        );
        CREATE TABLE IF NOT EXISTS mcp_audit (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          ts INTEGER NOT NULL,
          token_id TEXT,
          token_label TEXT,
          method TEXT,
          tool TEXT,
          args TEXT,
          ok INTEGER,
          duration_ms INTEGER,
          error TEXT,
          client_ip TEXT
        );
        CREATE TABLE IF NOT EXISTS alert_acks (
          alert_id TEXT PRIMARY KEY,
          acked INTEGER NOT NULL DEFAULT 1,
          tags TEXT NOT NULL DEFAULT '[]',
          updated_at INTEGER NOT NULL,
          updated_by TEXT
        );
        CREATE TABLE IF NOT EXISTS investigation_notes (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          ts INTEGER NOT NULL,
          entity TEXT NOT NULL,
          alert_id TEXT,
          note TEXT NOT NULL,
          token_label TEXT
        );
        """)
        con.commit()
    finally:
        con.close()


def create_token(data_dir, store_path, label, scope="read"):
    ensure_tables(store_path)
    label = str(label or "").strip()[:80]
    if not label:
        raise ValueError("token label is required")
    scopes = "read,write" if str(scope or "").strip().lower() in ("write", "read,write", "read+write") else "read"
    raw = TOKEN_PREFIX + secrets.token_urlsafe(32)
    prefix = raw[:len(TOKEN_PREFIX) + 6]
    tid = secrets.token_hex(8)
    now = int(time.time())
    con = sqlite3.connect(store_path, timeout=30)
    try:
        con.execute("INSERT INTO mcp_tokens(id,label,prefix,token_hash,scopes,created_at) VALUES(?,?,?,?,?,?)",
                    (tid, label, prefix, hashlib.sha256(raw.encode("utf-8")).hexdigest(), scopes, now))
        con.commit()
    finally:
        con.close()
    return {"id": tid, "label": label, "prefix": prefix, "scopes": scopes, "created_at": now, "token": raw}


def list_tokens(store_path):
    try:
        ensure_tables(store_path)
        con = sqlite3.connect(store_path, timeout=30)
        con.row_factory = sqlite3.Row
        try:
            rows = con.execute("SELECT id,label,prefix,scopes,created_at,last_used_at,revoked_at FROM mcp_tokens ORDER BY created_at DESC").fetchall()
            return [{"id": r["id"], "label": r["label"], "prefix": r["prefix"], "scopes": r["scopes"],
                     "created_at": r["created_at"], "last_used_at": r["last_used_at"],
                     "revoked": bool(r["revoked_at"])} for r in rows]
        finally:
            con.close()
    except Exception:
        return []


def revoke_token(store_path, token_id):
    ensure_tables(store_path)
    con = sqlite3.connect(store_path, timeout=30)
    try:
        cur = con.execute("UPDATE mcp_tokens SET revoked_at=? WHERE id=? AND revoked_at IS NULL", (int(time.time()), str(token_id or "")))
        con.commit()
        return cur.rowcount > 0
    finally:
        con.close()


def authenticate(store_path, raw_token, client_ip=""):
    raw_token = str(raw_token or "").strip()
    if not raw_token.startswith(TOKEN_PREFIX) or len(raw_token) < len(TOKEN_PREFIX) + 12:
        return None
    try:
        ensure_tables(store_path)
        prefix = raw_token[:len(TOKEN_PREFIX) + 6]
        con = sqlite3.connect(store_path, timeout=30)
        con.row_factory = sqlite3.Row
        try:
            rows = con.execute("SELECT id,label,prefix,token_hash,scopes,revoked_at FROM mcp_tokens WHERE prefix=? AND revoked_at IS NULL",
                               (prefix,)).fetchall()
            digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
            for r in rows:
                if hmac.compare_digest(str(r["token_hash"]), digest):
                    con.execute("UPDATE mcp_tokens SET last_used_at=?, last_ip=? WHERE id=?",
                                (int(time.time()), str(client_ip or "")[:80], r["id"]))
                    con.commit()
                    return {"id": r["id"], "label": r["label"], "prefix": r["prefix"], "scopes": r["scopes"]}
            return None
        finally:
            con.close()
    except Exception:
        return None


def rate_check(token_id):
    """Return 0 when allowed, else seconds until retry."""
    now = time.time()
    with _RATE_LOCK:
        hits = [t for t in _RATE.get(token_id, []) if now - t < RATE_WINDOW]
        if len(hits) >= RATE_LIMIT:
            _RATE[token_id] = hits
            return max(1, int(RATE_WINDOW - (now - hits[0])) + 1)
        hits.append(now)
        _RATE[token_id] = hits
        return 0


def audit(store_path, token, method, tool="", args=None, ok=True, duration_ms=0, error="", client_ip=""):
    try:
        ensure_tables(store_path)
        a = json.dumps(args or {}, ensure_ascii=True, separators=(",", ":"))
        if len(a) > MAX_AUDIT_ARGS:
            a = a[:MAX_AUDIT_ARGS] + "…"
        con = sqlite3.connect(store_path, timeout=30)
        try:
            con.execute("INSERT INTO mcp_audit(ts,token_id,token_label,method,tool,args,ok,duration_ms,error,client_ip) VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (int(time.time()), (token or {}).get("id") or "", (token or {}).get("label") or "",
                         str(method or "")[:80], str(tool or "")[:80], a, 1 if ok else 0,
                         int(duration_ms or 0), str(error or "")[:240], str(client_ip or "")[:80]))
            con.commit()
        finally:
            con.close()
    except Exception:
        pass


def recent_audit(store_path, limit=60):
    try:
        ensure_tables(store_path)
        con = sqlite3.connect(store_path, timeout=30)
        con.row_factory = sqlite3.Row
        try:
            rows = con.execute("SELECT ts,token_label,method,tool,args,ok,duration_ms,error,client_ip FROM mcp_audit ORDER BY id DESC LIMIT ?",
                               (max(1, min(200, int(limit or 60))),)).fetchall()
            return [dict(r) for r in rows]
        finally:
            con.close()
    except Exception:
        return []


def _content_result(value, is_error=False):
    try:
        text = json.dumps(value, default=str, ensure_ascii=False, separators=(",", ":"))
    except Exception:
        text = str(value)
    res = {"content": [{"type": "text", "text": text}]}
    if isinstance(value, (dict, list)):
        res["structuredContent"] = value
    if is_error:
        res["isError"] = True
    return res


def handle_rpc(payload, token, tools, dispatch, server_version="1.0.0"):
    """Handle one MCP JSON-RPC request. Returns a response dict or None for notifications."""
    if not isinstance(payload, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    rid = payload.get("id")
    method = str(payload.get("method") or "")
    params = payload.get("params") if isinstance(payload.get("params"), dict) else {}
    # Notifications have no id and expect no JSON-RPC response.
    if method.startswith("notifications/"):
        return None
    if method == "initialize":
        requested = str(params.get("protocolVersion") or "")
        supported = ("2025-06-18", "2025-03-26", "2024-11-05")
        return {"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": requested if requested in supported else supported[0],
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "argus", "version": server_version},
        }}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": rid, "result": {}}
    if method == "tools/list":
        # Read-only tokens only see read tools; write tools require read+write.
        can_write = _has_write_scope(token)
        public = []
        for t in tools:
            if t.get("scope", "read") == "write" and not can_write:
                continue
            public.append({"name": t["name"], "description": t["description"], "inputSchema": t["inputSchema"],
                           "annotations": {"readOnlyHint": t.get("scope", "read") == "read",
                                           "destructiveHint": False, "openWorldHint": False}})
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": public}}
    if method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        tdef = next((x for x in tools if x["name"] == name), None)
        if not tdef:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "Unknown tool: " + name}}
        if tdef.get("scope", "read") == "write" and not _has_write_scope(token):
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32003, "message": "This tool requires a read+write token"}}
        try:
            value = dispatch(name, args, token)
            return {"jsonrpc": "2.0", "id": rid, "result": _content_result(value)}
        except ValueError as e:
            return {"jsonrpc": "2.0", "id": rid, "result": _content_result({"error": str(e)}, True)}
        except Exception as e:
            return {"jsonrpc": "2.0", "id": rid, "result": _content_result({"error": "tool failed: " + str(e)[:200]}, True)}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "Method not found"}}
