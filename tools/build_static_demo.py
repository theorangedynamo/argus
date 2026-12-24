#!/usr/bin/env python3
"""Build the static public ARGUS demo bundle.

Runs the synthetic demo data generator and the normal demo app in a temporary
directory, exports every read-only API response the UI needs, and writes a
plain HTML/JS/JSON site. The output has no Python runtime and no live data.

Usage: python3 tools/build_static_demo.py [--out demo-static]
"""
import argparse
import ipaddress
import json
import os
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TABS = ["traffic", "attackers", "lists", "activity", "iot", "protection",
        "apps", "clients", "events", "tailnet"]
DAY = 86400
SNAPSHOT_SPANS = [3600, 6 * 3600, 12 * 3600, DAY, 2 * DAY, 3 * DAY, 7 * DAY,
                  14 * DAY, 30 * DAY, 60 * DAY, 90 * DAY, 180 * DAY, 365 * DAY]


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def write_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")


def rows(db_path, sql, params=()):
    con = sqlite3.connect(str(db_path))
    con.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in con.execute(sql, params).fetchall()]
    finally:
        con.close()


def ip_from_int(value):
    try:
        return str(ipaddress.IPv4Address(struct.pack("!I", int(value))))
    except Exception:
        return ""


def build(out_dir: Path):
    out_dir = out_dir.resolve()
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)

    tmp = Path(tempfile.mkdtemp(prefix="argus-static-demo-"))
    data_dir = tmp / "data"
    data_dir.mkdir()
    proc = None
    try:
        subprocess.run([sys.executable, str(ROOT / "tools" / "build_demo_data.py"),
                        "--out", str(data_dir)], check=True, cwd=str(ROOT))
        port = free_port()
        env = os.environ.copy()
        env.update({
            "DATA": str(data_dir), "HOME": str(tmp), "PORT": str(port),
            "ARGUS_DEMO": "1", "ARGUS_ALLOWED_HOSTS": "127.0.0.1,localhost",
            "ARGUS_UPDATE_CHECK": "0",
        })
        proc = subprocess.Popen([sys.executable, str(ROOT / "app.py")],
                                cwd=str(ROOT), env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        base = f"http://127.0.0.1:{port}"

        def get_json(path, timeout=30):
            url = base + path
            with urllib.request.urlopen(url, timeout=timeout) as response:
                return json.loads(response.read())

        for _ in range(120):
            try:
                with urllib.request.urlopen(base + "/healthz", timeout=2) as response:
                    if response.status == 200:
                        break
            except Exception:
                time.sleep(0.25)
        else:
            raise RuntimeError("demo server did not become healthy")

        now = int(time.time())
        meta = {"now": now, "built_at": now, "spans": SNAPSHOT_SPANS}
        version_file = ROOT / "VERSION"
        if version_file.exists():
            meta["version"] = version_file.read_text(encoding="utf-8").strip()

        overview = {}
        insights = {tab: {} for tab in TABS}
        for span in SNAPSHOT_SPANS:
            frm = now - span
            query = f"?from={frm}&to={now}"
            overview[str(span)] = get_json("/api/overview" + query)
            for tab in TABS:
                insights[tab][str(span)] = get_json("/api/insights" + query + "&tab=" + tab)

        # Full DNS payload for the longest range; the adapter re-filters rows
        # client-side for the normal last-24h DNS view and searches.
        dns_payload = get_json(f"/api/dns?from={now - 365 * DAY}&to={now}&limit=500")
        crowdsec_payload = get_json("/api/crowdsec?limit=200")
        config = get_json("/api/config")
        alerts = get_json("/api/alerts")
        mcp = get_json("/api/mcp")
        auth = get_json("/api/auth")

        skynet_db = data_dir / "skynet.db"
        dns_db = data_dir / "dns.db"
        raw = {
            "aiprot_events": rows(skynet_db, "SELECT ts,type,mac,src,dst,severity FROM aiprot_events ORDER BY ts DESC"),
            "app_traffic": rows(skynet_db, "SELECT mac,app,cat,tx,rx FROM app_traffic"),
            "skynet_rules": rows(skynet_db, "SELECT id,kind,action,type,entry,target,comment FROM skynet_rules"),
            "router_clients": rows(skynet_db, "SELECT mac,name,ip,conn,online FROM router_clients"),
            "skynet_iot": rows(skynet_db, "SELECT ip,mac,name,state,blocked FROM skynet_iot"),
            "router_events": rows(skynet_db, "SELECT ts,category,severity,message FROM router_events ORDER BY ts DESC"),
            "dns_queries": rows(dns_db, "SELECT ts,client_ip,client_name,domain,qtype,verdict,reason,"
                                       "filter_name,rule_text,answer,upstream,elapsed_ms,source "
                                       "FROM dns_queries ORDER BY ts DESC"),
            "tailnet_devices": insights["tailnet"][str(SNAPSHOT_SPANS[-1])].get("devices", []),
        }

        # Exact IP/MAC snapshots keep country/filter/tailnet enrichment. Every
        # candidate comes from the synthetic tables, so no live address is used.
        candidate_ips = set()
        for r in rows(skynet_db, "SELECT DISTINCT src AS x FROM events UNION SELECT DISTINCT dst FROM events"):
            ip = ip_from_int(r["x"])
            if ip:
                candidate_ips.add(ip)
        for key in ("aiprot_events", "router_clients", "skynet_iot"):
            for r in raw[key]:
                for fld in ("src", "dst", "ip"):
                    if r.get(fld):
                        candidate_ips.add(str(r[fld]))
        for r in raw["dns_queries"]:
            if r.get("client_ip"):
                candidate_ips.add(str(r["client_ip"]))
        for d in raw["tailnet_devices"]:
            for ip in d.get("ips") or []:
                candidate_ips.add(str(ip))
            if d.get("ip"):
                candidate_ips.add(str(d["ip"]))
        candidate_macs = set()
        for key in ("aiprot_events", "router_clients", "skynet_iot"):
            for r in raw[key]:
                if r.get("mac"):
                    candidate_macs.add(str(r["mac"]).upper())

        entities = {}
        for ip in sorted(candidate_ips):
            try:
                entities[ip] = get_json("/api/investigate?q=" + urllib.parse.quote(ip))
            except Exception:
                pass
        for mac in sorted(candidate_macs):
            try:
                entities[mac] = get_json("/api/investigate?q=" + urllib.parse.quote(mac))
            except Exception:
                pass

        # Static site files.
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        marker = '<script src="/world.js"></script>\n<script>'
        if marker not in html:
            raise RuntimeError("index.html injection point not found")
        html = html.replace(marker,
                            '<script src="/world.js"></script>\n<script src="/demo-static.js"></script>\n<script>',
                            1)
        (out_dir / "index.html").write_text(html, encoding="utf-8")
        shutil.copy2(ROOT / "world.js", out_dir / "world.js")
        shutil.copy2(ROOT / "tools" / "static_demo_adapter.js", out_dir / "demo-static.js")

        write_json(out_dir / "data" / "meta.json", meta)
        write_json(out_dir / "data" / "overview.json", overview)
        write_json(out_dir / "data" / "insights.json", insights)
        write_json(out_dir / "data" / "dns.json", dns_payload)
        write_json(out_dir / "data" / "crowdsec.json", crowdsec_payload)
        write_json(out_dir / "data" / "config.json", config)
        write_json(out_dir / "data" / "alerts.json", alerts)
        write_json(out_dir / "data" / "mcp.json", mcp)
        write_json(out_dir / "data" / "auth.json", auth)
        write_json(out_dir / "data" / "investigate_entities.json", entities)
        write_json(out_dir / "data" / "raw.json", raw)

        (out_dir / "_headers").write_text(
            "/*\n"
            "  X-Content-Type-Options: nosniff\n"
            "  X-Frame-Options: DENY\n"
            "  Referrer-Policy: strict-origin-when-cross-origin\n"
            "  Permissions-Policy: geolocation=(), microphone=(), camera=()\n"
            "  Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
            "font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'\n"
            "/index.html\n"
            "  Cache-Control: no-cache\n"
            "/world.js\n"
            "  Cache-Control: public, max-age=3600\n"
            "/demo-static.js\n"
            "  Cache-Control: public, max-age=300, must-revalidate\n"
            "/data/*\n"
            "  Cache-Control: public, max-age=300, must-revalidate\n",
            encoding="utf-8")

        total = sum(p.stat().st_size for p in out_dir.rglob("*") if p.is_file())
        print(f"static demo built at {out_dir} ({len(entities)} entity snapshots, {total / 1024:.0f} KiB)")
        print("static demo ready; deploy with argus-static-demo-deploy.sh")
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except Exception:
                proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "demo-static"))
    args = ap.parse_args()
    build(Path(args.out))
