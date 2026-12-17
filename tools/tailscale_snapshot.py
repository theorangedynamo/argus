#!/usr/bin/env python3
"""Write a sanitized Tailscale status snapshot for ARGUS.

Reads `tailscale status --json` (from the local CLI, a Docker container, stdin or
the LocalAPI socket), drops keys/user IDs/emails and writes the small normalized
JSON ARGUS reads as /data/tailscale_status.json.

Examples:
  python3 tools/tailscale_snapshot.py --out /srv/argus/data/tailscale_status.json
  python3 tools/tailscale_snapshot.py --container tailscale --out /srv/argus/data/tailscale_status.json
  tailscale status --json | python3 tools/tailscale_snapshot.py > data/tailscale_status.json
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
from datetime import datetime


def iso_ts(v):
    if not v or not isinstance(v, str):
        return None
    try:
        ts = int(datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp())
        return ts if ts > 0 else None
    except Exception:
        return None


def clean_device(p, is_self=False):
    if not isinstance(p, dict):
        return None
    ips = p.get("ips") if isinstance(p.get("ips"), list) else p.get("TailscaleIPs") or []
    ips = [str(x) for x in ips if x]
    raw_last = p.get("last_seen")
    last_seen = raw_last if isinstance(raw_last, int) and raw_last > 0 else iso_ts(p.get("LastSeen"))
    raw_created = p.get("created")
    created = raw_created if isinstance(raw_created, int) and raw_created > 0 else iso_ts(p.get("Created"))
    routes = p.get("routes") if isinstance(p.get("routes"), list) else (p.get("PrimaryRoutes") or [])
    tags = p.get("tags") if isinstance(p.get("tags"), list) else (p.get("Tags") or [])
    online = p.get("online") if "online" in p else p.get("Online")
    exit_node = p.get("exit_node") if "exit_node" in p else p.get("ExitNode")
    exit_opt = p.get("exit_node_option") if "exit_node_option" in p else p.get("ExitNodeOption")
    rx = p.get("rx_bytes") if "rx_bytes" in p else p.get("RxBytes")
    tx = p.get("tx_bytes") if "tx_bytes" in p else p.get("TxBytes")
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
        "rx_bytes": int(rx) if isinstance(rx, (int, float)) else 0,
        "tx_bytes": int(tx) if isinstance(tx, (int, float)) else 0,
    }


def sanitize(raw):
    if not isinstance(raw, dict):
        raise ValueError("bad Tailscale status JSON")
    if isinstance(raw.get("peers"), list) and isinstance(raw.get("tailnet"), dict):
        tail = raw.get("tailnet") or {}
        selfd = clean_device(raw.get("self") or {}, True)
        return {
            "backend_state": raw.get("backend_state"),
            "version": raw.get("version"),
            "tailnet": {"suffix": tail.get("suffix") or "", "magic_dns": bool(tail.get("magic_dns"))},
            "self": selfd,
            "peers": [x for x in (clean_device(q) for q in raw.get("peers") or []) if x],
            "health": raw.get("health") or [],
        }
    tail_obj = raw.get("CurrentTailnet") or {}
    return {
        "backend_state": raw.get("BackendState"),
        "version": raw.get("Version"),
        "tailnet": {"suffix": tail_obj.get("MagicDNSSuffix") or raw.get("MagicDNSSuffix") or "",
                    "magic_dns": bool(tail_obj.get("MagicDNSEnabled"))},
        "self": clean_device(raw.get("Self") or {}, True),
        "peers": [x for x in (clean_device(p) for p in (raw.get("Peer") or {}).values()) if x],
        "health": raw.get("Health") or [],
    }


def localapi(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(4.0)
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


def read_status(args):
    if args.stdin:
        return json.load(sys.stdin)
    if args.socket:
        return localapi(args.socket)
    cmd = ["docker", "exec", args.container, "tailscale", "status", "--json"] if args.container else ["tailscale", "status", "--json"]
    out = subprocess.check_output(cmd, timeout=25, stderr=subprocess.PIPE)
    return json.loads(out)


def write_atomic(path, data):
    d = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = tempfile.mkstemp(prefix=".tailscale-", dir=d)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=1)
            f.write("\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except Exception:
            pass
        raise


def main():
    ap = argparse.ArgumentParser(description="Write a sanitized Tailscale status snapshot for ARGUS")
    ap.add_argument("--out", help="output JSON file (default: stdout)")
    ap.add_argument("--container", help="run `docker exec <name> tailscale status --json`")
    ap.add_argument("--socket", help="read status from the Tailscale LocalAPI unix socket")
    ap.add_argument("--stdin", action="store_true", help="read raw status JSON from stdin")
    args = ap.parse_args()
    try:
        raw = read_status(args)
        data = sanitize(raw)
        data["available"] = True
        data["source"] = "socket" if args.socket else ("stdin" if args.stdin else ("container" if args.container else "cli"))
        data["collected_at"] = int(datetime.now().timestamp())
        code = 0
    except Exception as e:
        data = {"available": False, "error": str(e)[:300], "source": None,
                "collected_at": int(datetime.now().timestamp()), "backend_state": None, "version": None,
                "tailnet": {}, "self": None, "peers": [], "health": []}
        code = 1
    if args.out:
        write_atomic(args.out, data)
    else:
        json.dump(data, sys.stdout, indent=1)
        sys.stdout.write("\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
