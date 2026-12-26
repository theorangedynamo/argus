"""ARGUS test suite (stdlib unittest only).

Run from the repo root:
    python3 -m unittest discover -s tests -v

The HTTP tests start an isolated ARGUS server against a temporary synthetic
data directory. They never touch production data, a real router, DNS, or secrets.
"""
import json
import os
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import auth  # noqa: E402
import dns_service  # noqa: E402
import crowdsec_service  # noqa: E402
from store import Store, day_floor  # noqa: E402


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class ArgusServer:
    """Run app.py against fresh synthetic data for the lifetime of a test class."""

    def __init__(self, demo=False):
        self.tmp = tempfile.TemporaryDirectory(prefix="argus-test-")
        self.data = Path(self.tmp.name) / "data"
        self.data.mkdir()
        subprocess.run([sys.executable, str(ROOT / "tools" / "build_demo_data.py"),
                        "--out", str(self.data)], check=True, cwd=str(ROOT),
                       stdout=subprocess.DEVNULL)
        cfg_path = self.data / "config.json"
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        cfg.update({"router_host": "127.0.0.1", "ssh_user": "test",
                    "ssh_key": "/nonexistent/argus-test-key",
                    "pull_interval": 86400, "lists_interval": 86400,
                    "shodan_enabled": False, "update_check": False,
                    "auto_cleanup": False})
        cfg_path.write_text(json.dumps(cfg, indent=1), encoding="utf-8")
        self.demo = demo
        self.port = free_port()
        env = os.environ.copy()
        env.update({"DATA": str(self.data), "HOME": self.tmp.name,
                    "PORT": str(self.port), "ARGUS_DEBUG": "1",
                    "ARGUS_UPDATE_CHECK": "0",
                    "ARGUS_ALLOWED_HOSTS": "127.0.0.1,localhost",
                    "ROUTER_HOST": "127.0.0.1", "SSH_KEY": "/nonexistent/argus-test-key",
                    "PULL_INTERVAL": "86400", "LISTS_INTERVAL": "86400"})
        if demo:
            env["ARGUS_DEMO"] = "1"
        else:
            env.pop("ARGUS_DEMO", None)
        self.proc = subprocess.Popen([sys.executable, str(ROOT / "app.py")],
                                     cwd=str(ROOT), env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.base = f"http://127.0.0.1:{self.port}"
        deadline = time.time() + 25
        last = None
        while time.time() < deadline:
            try:
                status, _, _ = self.request("GET", "/healthz")
                if status == 200:
                    return
            except Exception as exc:
                last = exc
            time.sleep(0.2)
        self.close()
        raise RuntimeError(f"test ARGUS server did not start: {last}")

    def request(self, method, path, body=None, headers=None):
        data = None
        req_headers = {"Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(self.base + path, method=method, data=data, headers=req_headers)
        try:
            with urllib.request.urlopen(req, timeout=15) as response:
                raw = response.read().decode("utf-8", "replace")
                try:
                    parsed = json.loads(raw)
                except Exception:
                    parsed = raw
                return response.status, parsed, response.headers
        except urllib.error.HTTPError as error:
            try:
                raw = error.read().decode("utf-8", "replace")
            finally:
                error.close()
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = raw
            return error.code, parsed, error.headers

    def close(self):
        try:
            self.proc.terminate()
            self.proc.wait(timeout=8)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
        self.tmp.cleanup()


class UnitHelpers(unittest.TestCase):
    def test_dns_summary_counts(self):
        summary = dns_service._summary_from_stats({
            "num_dns_queries": 200, "num_blocked_filtering": 25,
            "top_blocked_domains": [{"ads.example": 5}, {"tracker.example": 3}],
            "top_queried_domains": [{"portal.example": 10}],
            "top_clients": [{"192.168.50.10": 7}],
        })
        self.assertEqual(summary["queries"], 200)
        self.assertEqual(summary["blocked"], 25)
        self.assertEqual(summary["block_rate"], 12.5)
        self.assertEqual(summary["top_blocked"][0]["domain"], "ads.example")

    def test_day_floor(self):
        self.assertEqual(day_floor(1700000000) % 86400, 0)
        self.assertLessEqual(day_floor(1700000000), 1700000000)

    def test_auth_roundtrip_and_sessions(self):
        with tempfile.TemporaryDirectory(prefix="argus-auth-") as tmp:
            password = "Correct-Horse-Battery-42!"
            cfg, err = auth.enable(tmp, "admin", password, password)
            self.assertIsNone(err)
            self.assertTrue(auth.is_enabled(tmp))
            self.assertTrue(auth.authenticate(tmp, "admin", password))
            self.assertFalse(auth.authenticate(tmp, "admin", "wrong-password"))
            session = auth.make_session(tmp, now=1000)
            self.assertTrue(auth.verify_session(tmp, session, now=1001))
            self.assertFalse(auth.verify_session(tmp, session + "x", now=1001))
            self.assertFalse(auth.verify_session(tmp, session, now=1000 + auth.SESSION_TTL + 1))
            disabled, err = auth.disable(tmp, password)
            self.assertIsNone(err)
            self.assertTrue(disabled)
            self.assertFalse(auth.is_enabled(tmp))

    def test_adguard_normalize_malformed_rules(self):
        # A provider returning a non-list `rules` value must not crash the poll.
        ev = dns_service._normalize_query("adguard", {
            "time": "2026-01-01T00:00:00Z",
            "question": {"name": "Example.COM", "type": "A"},
            "rules": {"unexpected": "shape"},
            "reason": "NotFilteredNotFound",
        })
        self.assertEqual(ev["domain"], "example.com")
        self.assertEqual(ev["rule_text"], "")
        self.assertEqual(ev["verdict"], "allowed")

    def test_router_syslog_counters_feed_ban_counters(self):
        """Skynet v9 puts the [#] IPs/Ranges summary in syslog; it must become a
        ban-set snapshot (epoch set, deduped) and backfill old router_events."""
        msg = ("Skynet: [#] 50455 IPs (+0) -- 59937 Ranges Banned (+0) || "
               "56058 Inbound -- 422 Outbound Connections Blocked! [cron: rules refresh] [5s]")
        other = ("Skynet: [#] 51542 IPs (+0) -- 59962 Ranges Banned (+58) || "
                 "50344 Inbound -- 422 Outbound Connections Blocked! [cli: firewall start] [15s]")
        with tempfile.TemporaryDirectory(prefix="argus-ban-") as tmp:
            st = Store(os.path.join(tmp, "skynet.db"), 365)
            try:
                # A pre-existing syslog row (ingested before the parser existed)
                # must be picked up by the startup backfill.
                now = 1798107940
                st.ingest_router_events([(now - 3600, "skynet", "notice", other)], now)
                st.con.execute("DELETE FROM ban_counters")  # simulate old data
                st.con.commit()
                self.assertEqual(st.backfill_ban_counters(), 1)
                st.backfill_ban_counters()
                st.ingest_router_events([(now, "skynet", "info", msg),
                                         (now, "skynet", "info", msg)], now + 30)
                rows = st.con.execute(
                    "SELECT epoch, ips, ranges, inbound, outbound FROM ban_counters "
                    "WHERE epoch > 0 ORDER BY epoch").fetchall()
                self.assertEqual(len(rows), 2)
                self.assertEqual(tuple(rows[0]), (now - 3600, 51542, 59962, 50344, 422))
                self.assertEqual(tuple(rows[1]), (now, 50455, 59937, 56058, 422))
            finally:
                st.con.close()

    def test_dns_payload_from_zero_is_not_missing(self):
        with tempfile.TemporaryDirectory(prefix="argus-dns-payload-") as tmp:
            with open(os.path.join(tmp, "dns.json"), "w", encoding="utf-8") as fh:
                json.dump({"enabled": True, "provider": "adguard", "url": "http://127.0.0.1:9"}, fh)
            dns_service._ensure_db(tmp)
            con = __import__("sqlite3").connect(os.path.join(tmp, "dns.db"))
            try:
                con.execute(
                    "INSERT INTO dns_queries(source,ts,client_ip,domain,verdict,event_key) "
                    "VALUES('adguard',100,'192.0.2.5','old.example','blocked','k1')")
                con.commit()
            finally:
                con.close()
            out = dns_service.payload(tmp, from_ts=0, to_ts=1000000000, limit=10)
            self.assertEqual([r["ts"] for r in out["recent"]], [100])
            out = dns_service.payload(tmp, from_ts=0, to_ts=1000000000, limit=0)
            self.assertEqual(len(out["recent"]), 1)


class CrowdSecUnitTests(unittest.TestCase):
    def test_config_blank_key_and_validation(self):
        with tempfile.TemporaryDirectory(prefix="argus-cs-") as tmp:
            cfg, err = crowdsec_service.save_config(tmp, {"url": "ftp://bad"})
            self.assertIsNotNone(err)
            cfg, err = crowdsec_service.save_config(tmp, {"url": "http://127.0.0.1:8080", "api_key": "k1", "enabled": True})
            self.assertIsNone(err)
            self.assertTrue(cfg["enabled"])
            cfg, err = crowdsec_service.save_config(tmp, {"api_key": ""})
            self.assertIsNone(err)
            self.assertEqual(cfg["api_key"], "k1")
            pub = crowdsec_service.public_state(tmp)
            self.assertTrue(pub["config"]["has_api_key"])
            self.assertNotIn("api_key", pub["config"])

    def test_metrics_version_parsing_and_url_config(self):
        self.assertEqual(crowdsec_service.normalize_version("v1.8.3-8a7a1774"), "1.8.3")
        self.assertEqual(crowdsec_service.parse_metrics_version('cs_info{version="v1.8.3-8a7a1774"} 0'), "1.8.3")
        self.assertEqual(crowdsec_service.parse_metrics_version("no metric here"), "")
        with tempfile.TemporaryDirectory(prefix="argus-cs-") as tmp:
            cfg, err = crowdsec_service.save_config(tmp, {"metrics_url": "ftp://bad"})
            self.assertIsNotNone(err)
            cfg, err = crowdsec_service.save_config(tmp, {"url": "http://127.0.0.1:8080", "api_key": "k1",
                                                          "enabled": True,
                                                          "metrics_url": "http://127.0.0.1:6060/metrics"})
            self.assertIsNone(err)
            self.assertEqual(cfg["metrics_url"], "http://127.0.0.1:6060/metrics")
            self.assertEqual(crowdsec_service.public_state(tmp)["config"]["metrics_url"], "http://127.0.0.1:6060/metrics")

    def test_decision_normalization_and_filter(self):
        now = int(time.time())
        row = crowdsec_service._norm_decision({"value": "203.0.113.7", "scope": "Ip", "type": "ban",
                                               "scenario": "test/scenario", "until": now + 60}, now)
        self.assertTrue(row["active"])
        with tempfile.TemporaryDirectory(prefix="argus-cs-") as tmp:
            cache = {"decisions": [row, crowdsec_service._norm_decision({"value": "198.51.100.0/24", "scope": "Range", "until": now - 1}, now)]}
            cache["decisions"] = [d for d in cache["decisions"] if d and d.get("active")]
            cache["summary"] = crowdsec_service._summarize(cache["decisions"])
            crowdsec_service._atomic_write(crowdsec_service._cache_path(tmp), cache)
            payload = crowdsec_service.payload(tmp, search="scenario")
            self.assertEqual(payload["total"], 1)
            self.assertEqual(crowdsec_service.investigate(tmp, ips=["203.0.113.7"])[0]["value"], "203.0.113.7")

    def test_push_config_requires_machine_credentials(self):
        with tempfile.TemporaryDirectory(prefix="argus-cs-") as tmp:
            cfg, err = crowdsec_service.save_config(tmp, {"url": "http://127.0.0.1:8080", "api_key": "k1",
                                                          "enabled": True, "push_enabled": True})
            self.assertIsNotNone(err)
            cfg, err = crowdsec_service.save_config(tmp, {"url": "http://127.0.0.1:8080", "api_key": "k1",
                                                          "enabled": True, "machine_id": "argus-push",
                                                          "machine_password": "pw", "push_enabled": True,
                                                          "push_threshold": 30, "push_cooldown_s": 600})
            self.assertIsNone(err)
            self.assertTrue(cfg["push_enabled"])
            pub = crowdsec_service.public_state(tmp)
            self.assertTrue(pub["config"]["has_machine_password"])
            self.assertNotIn("machine_password", pub["config"])
            cfg, err = crowdsec_service.save_config(tmp, {"machine_password": ""})
            self.assertIsNone(err)
            self.assertEqual(cfg["machine_password"], "pw")

    def test_repeat_sources_threshold_and_private_skip(self):
        with tempfile.TemporaryDirectory(prefix="argus-cs-") as tmp:
            con = sqlite3.connect(os.path.join(tmp, "skynet.db"))
            con.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, ts INTEGER, kind INTEGER, src INTEGER)")
            public = struct.unpack("!I", socket.inet_aton("8.8.8.8"))[0]
            lan = struct.unpack("!I", socket.inet_aton("192.168.50.50"))[0]
            now = 1798250000
            for i in range(31):
                con.execute("INSERT INTO events(ts,kind,src) VALUES(?,1,?)", (now - 30 + i, public))
            for i in range(40):
                con.execute("INSERT INTO events(ts,kind,src) VALUES(?,1,?)", (now - 20 + i, lan))
            con.commit()
            con.close()
            rows = crowdsec_service._repeat_sources(tmp, now, 60, 30)
            self.assertEqual([r["ip"] for r in rows], ["8.8.8.8"])
            self.assertEqual(rows[0]["count"], 31)
            self.assertEqual(crowdsec_service._repeat_sources(tmp, now, 60, 40), [])

    def test_push_once_posts_alert_and_honors_cooldown(self):
        seen = {"login": 0, "alerts": []}

        class StubLAPI(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                data = json.loads(body or b"{}")
                if self.path == "/v1/watchers/login":
                    seen["login"] += 1
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"token": "tok1"}).encode())
                    return
                if self.path == "/v1/alerts":
                    if self.headers.get("Authorization") != "Bearer tok1":
                        self.send_response(401)
                        self.end_headers()
                        return
                    seen["alerts"].append(data)
                    self.send_response(201)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'["1"]')
                    return
                self.send_response(404)
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), StubLAPI)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory(prefix="argus-cs-") as tmp:
                url = "http://127.0.0.1:%d" % srv.server_address[1]
                cfg, err = crowdsec_service.save_config(tmp, {
                    "url": url, "api_key": "k1", "enabled": True, "push_enabled": True,
                    "machine_id": "argus-push", "machine_password": "pw",
                    "push_threshold": 30, "push_cooldown_s": 600,
                })
                self.assertIsNone(err)
                now = 1798250000
                src = [{"ip": "8.8.8.8", "count": 35, "first": now - 40, "last": now}]
                res = crowdsec_service.push_once(tmp, now=now, sources=src)
                self.assertTrue(res["ok"])
                self.assertEqual(res["sent"], 1)
                self.assertEqual(seen["login"], 1)
                self.assertEqual(len(seen["alerts"]), 1)
                alert = seen["alerts"][0][0]
                self.assertEqual(alert["scenario"], crowdsec_service.PUSH_SCENARIO)
                self.assertEqual(alert["source"]["value"], "8.8.8.8")
                self.assertTrue(alert["remediation"])
                self.assertIn("scenario_hash", alert)
                self.assertIn("scenario_version", alert)
                # Same source inside the cooldown window is not pushed again.
                res2 = crowdsec_service.push_once(tmp, now=now + 60, sources=src)
                self.assertEqual(res2["sent"], 0)
                self.assertEqual(len(seen["alerts"]), 1)
                pub = crowdsec_service.public_state(tmp)
                self.assertEqual(pub["status"]["push_sent"], 1)
        finally:
            srv.shutdown()
            srv.server_close()


class DemoHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ArgusServer(demo=True)

    @classmethod
    def tearDownClass(cls):
        cls.server.close()

    def test_health_and_demo_config(self):
        status, body, _ = self.server.request("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(body, "ok")
        status, cfg, _ = self.server.request("GET", "/api/config")
        self.assertEqual(status, 200)
        self.assertTrue(cfg.get("demo"))
        expected_version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(cfg.get("argus_version"), expected_version)

    def test_overview_insights_dns_and_investigate(self):
        status, overview, _ = self.server.request("GET", "/api/overview?from=1&to=9999999999")
        self.assertEqual(status, 200)
        self.assertIn("totals", overview)
        status, tailnet, _ = self.server.request("GET", "/api/insights?tab=tailnet")
        self.assertEqual(status, 200)
        self.assertTrue(tailnet.get("devices"))
        status, dns, _ = self.server.request("GET", "/api/dns?limit=10")
        self.assertEqual(status, 200)
        self.assertTrue(dns.get("enabled"))
        self.assertTrue(dns.get("recent"))
        status, inv, _ = self.server.request("GET", "/api/investigate?q=demo")
        self.assertEqual(status, 200)
        self.assertEqual(inv.get("kind"), "text")
        self.assertIn("tailnet_devices", inv)

    def test_crowdsec_demo_payload(self):
        status, body, _ = self.server.request("GET", "/api/crowdsec?limit=50")
        self.assertEqual(status, 200)
        self.assertEqual(body.get("summary", {}).get("total"), 3)
        self.assertTrue(body.get("decisions"))
        row = body["decisions"][0]
        for field in ("value", "scope", "type", "scenario", "origin"):
            self.assertIn(field, row)
        status, cfg, _ = self.server.request("GET", "/api/config")
        self.assertEqual(status, 200)
        self.assertTrue(cfg.get("crowdsec", {}).get("config", {}).get("enabled"))
        self.assertTrue(cfg.get("crowdsec", {}).get("config", {}).get("has_api_key"))
        cu = cfg.get("crowdsec_update", {})
        self.assertTrue(cu.get("enabled"))
        self.assertEqual(cu.get("installed"), "1.8.3")

    def test_crowdsec_feed_is_ndjson(self):
        status, body, _ = self.server.request("GET", "/api/crowdsec/feed?since=0&limit=5")
        self.assertEqual(status, 200)
        lines = [line for line in str(body).splitlines() if line.strip()]
        self.assertTrue(lines, "demo feed should have inbound events")
        row = json.loads(lines[0])
        self.assertEqual(row.get("event_type"), "skynet")
        self.assertEqual(row.get("kind"), 1)
        self.assertTrue(row.get("source_ip"))

    def test_protection_maps_mac_to_hostname(self):
        status, prot, _ = self.server.request("GET", "/api/insights?tab=protection&from=1&to=9999999999")
        self.assertEqual(status, 200)
        top = prot.get("top_devices") or []
        self.assertTrue(top, "demo protection data should have top devices")
        self.assertTrue(any(row.get("mac") and row.get("hostname") for row in top))
        events = prot.get("events") or []
        self.assertTrue(events)
        self.assertTrue(any(row.get("mac") and row.get("hostname") for row in events))

    def test_demo_writes_are_rejected(self):
        status, _, _ = self.server.request("POST", "/api/config", {"connection_mode": "push"})
        self.assertEqual(status, 403)
        status, _, _ = self.server.request("POST", "/api/alerts", {"config": {}})
        self.assertEqual(status, 403)
        status, _, _ = self.server.request("POST", "/api/mcp/config", {"enabled": True})
        self.assertEqual(status, 403)

    def test_mcp_is_blocked_in_demo_mode(self):
        # Demo mode rejects every write before MCP's own disabled check.
        status, _, _ = self.server.request("POST", "/mcp", {
            "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        self.assertEqual(status, 403)


class NonDemoHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ArgusServer(demo=False)

    @classmethod
    def tearDownClass(cls):
        cls.server.close()

    def test_config_write_roundtrip(self):
        status, body, _ = self.server.request("POST", "/api/config", {"connection_mode": "push"})
        self.assertEqual(status, 200)
        self.assertTrue(body.get("ok"))
        self.assertEqual(body.get("config", {}).get("connection_mode"), "push")
        status, cfg, _ = self.server.request("GET", "/api/config")
        self.assertEqual(status, 200)
        self.assertEqual(cfg.get("config", {}).get("connection_mode"), "push")
        status, body, _ = self.server.request("POST", "/api/config", {"connection_mode": "pull"})
        self.assertEqual(status, 200)
        self.assertEqual(body.get("config", {}).get("connection_mode"), "pull")

    def test_mcp_token_lifecycle_and_read_scope(self):
        status, body, _ = self.server.request("POST", "/api/mcp/config", {"enabled": True})
        self.assertEqual(status, 200)
        self.assertTrue(body.get("ok"))
        status, created, _ = self.server.request("POST", "/api/mcp/tokens",
                                                 {"label": "unit-test", "scope": "read"})
        self.assertEqual(status, 200)
        token = created.get("token")
        self.assertTrue(token.startswith("argus_mcp_"))
        token_id = created.get("token_info", {}).get("id")
        headers = {"Authorization": "Bearer " + token,
                   "Accept": "application/json, text/event-stream"}

        status, payload, _ = self.server.request("POST", "/mcp", {
            "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}, headers)
        self.assertEqual(status, 200)
        names = [t.get("name") for t in payload.get("result", {}).get("tools", [])]
        self.assertIn("argus_status", names)
        # A read-only token must not be offered write tools.
        self.assertNotIn("argus_ack_alert", names)
        self.assertNotIn("argus_delete_investigation_note", names)

        # A read+write token sees the write tools as well.
        status, write_created, _ = self.server.request(
            "POST", "/api/mcp/tokens", {"label": "unit-writer", "scope": "write"})
        self.assertEqual(status, 200)
        write_headers = {"Authorization": "Bearer " + write_created["token"],
                         "Accept": "application/json, text/event-stream"}
        status, payload, _ = self.server.request("POST", "/mcp", {
            "jsonrpc": "2.0", "id": 11, "method": "tools/list", "params": {}}, write_headers)
        self.assertEqual(status, 200)
        write_names = [t.get("name") for t in payload.get("result", {}).get("tools", [])]
        self.assertIn("argus_ack_alert", write_names)
        status, body, _ = self.server.request(
            "POST", "/api/mcp/tokens/revoke", {"id": write_created["token_info"]["id"]})
        self.assertEqual(status, 200)
        self.assertTrue(body.get("ok"))

        status, payload, _ = self.server.request("POST", "/mcp", {
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "argus_status", "arguments": {}}}, headers)
        self.assertEqual(status, 200)
        self.assertNotIn("error", payload)

        # A read-only token must be rejected on a write tool.
        status, payload, _ = self.server.request("POST", "/mcp", {
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "argus_ack_alert", "arguments": {"alert_id": "x", "ack": True}}}, headers)
        self.assertEqual(status, 200)
        self.assertIn("error", payload)

        status, body, _ = self.server.request("POST", "/api/mcp/tokens/revoke", {"id": token_id})
        self.assertEqual(status, 200)
        self.assertTrue(body.get("ok"))
        status, _, _ = self.server.request("POST", "/mcp", {
            "jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}}, headers)
        self.assertEqual(status, 401)

        status, body, _ = self.server.request("POST", "/api/mcp/config", {"enabled": False})
        self.assertEqual(status, 200)
        status, _, _ = self.server.request("POST", "/mcp", {
            "jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}})
        self.assertEqual(status, 404)

    def test_string_booleans_are_not_truthy(self):
        # "false" as a string must stay false for notification and MCP switches.
        status, body, _ = self.server.request("POST", "/api/alerts", {"config": {
            "channels": {"pushover": {"enabled": "false", "min_severity": "warning"}},
            "rules": {"port_scan": {"enabled": "false"}},
            "quiet_hours": {"enabled": "false"},
            "digest": {"enabled": "false"},
        }})
        self.assertEqual(status, 200)
        self.assertTrue(body.get("ok"))
        cfg = body.get("config", {})
        self.assertIs(cfg["channels"]["pushover"]["enabled"], False)
        self.assertIs(cfg["rules"]["port_scan"]["enabled"], False)
        self.assertIs(cfg["quiet_hours"]["enabled"], False)
        self.assertIs(cfg["digest"]["enabled"], False)
        status, body, resp = self.server.request(
            "POST", "/api/alerts", {"config": {"channels": {"pushover": {"enabled": "maybe"}}}})
        self.assertEqual(status, 400)
        self.assertFalse(body.get("ok"))

        status, body, _ = self.server.request("POST", "/api/mcp/config", {"enabled": "false"})
        self.assertEqual(status, 200)
        self.assertFalse(body.get("mcp", {}).get("enabled"))
        status, body, _ = self.server.request("POST", "/api/mcp/config", {"enabled": "true"})
        self.assertEqual(status, 200)
        self.assertTrue(body.get("mcp", {}).get("enabled"))
        status, _, _ = self.server.request("POST", "/api/mcp/config", {"enabled": False})
        self.assertEqual(status, 200)

    def test_dns_config_password_is_write_only_and_preserved(self):
        status, body, _ = self.server.request("POST", "/api/dns/config", {"config": {
            "provider": "adguard", "url": "http://127.0.0.1:9", "username": "admin",
            "password": "super-secret-dns-pass", "enabled": False}})
        self.assertEqual(status, 200)
        self.assertTrue(body.get("ok"))
        raw = json.dumps(body)
        self.assertNotIn("super-secret-dns-pass", raw)
        self.assertTrue(body["dns"]["config"]["has_password"])
        # Blank password keeps the stored one when other fields change.
        status, body, _ = self.server.request("POST", "/api/dns/config", {"config": {
            "provider": "adguard", "url": "http://127.0.0.1:9", "username": "admin2",
            "password": "", "enabled": False}})
        self.assertEqual(status, 200)
        self.assertTrue(body["dns"]["config"]["has_password"])
        self.assertEqual(body["dns"]["config"]["username"], "admin2")
        self.assertNotIn("super-secret-dns-pass", json.dumps(body))


class ReleaseHygieneTests(unittest.TestCase):
    """Static checks that release artifacts ship every runtime module."""

    MODULES = ("app.py", "auth.py", "store.py", "dns_service.py", "mcp_service.py", "crowdsec_service.py",
               "index.html", "login.html", "world.js", "VERSION")

    def test_installer_copies_and_checks_all_modules(self):
        text = (ROOT / "install.sh").read_text(encoding="utf-8")
        check_line = next((ln for ln in text.splitlines() if ln.strip().startswith("for f in ")), "")
        cp_line = next((ln for ln in text.splitlines() if ln.strip().startswith("cp \"$SRC/app.py\"")), "")
        for name in self.MODULES:
            self.assertIn(name, check_line, "install.sh source check missing " + name)
            self.assertIn(name, cp_line, "install.sh copy list missing " + name)

    def test_dockerfile_and_style_doc_list_all_modules(self):
        dockerfile = (ROOT / "docker" / "Dockerfile").read_text(encoding="utf-8")
        copy_line = next((ln for ln in dockerfile.splitlines() if ln.startswith("COPY app.py")), "")
        for name in self.MODULES:
            self.assertIn(name, copy_line, "Dockerfile COPY missing " + name)
        style = (ROOT / "docs" / "code-style.md").read_text(encoding="utf-8")
        compile_line = next((ln for ln in style.splitlines() if "py_compile" in ln), "")
        for name in self.MODULES:
            if name.endswith(".py"):
                self.assertIn(name, compile_line, "code-style py_compile missing " + name)

    def test_demo_connection_mode_is_local_preview(self):
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        start = html.index("async function saveConnMode")
        body = html[start:start + 600]
        self.assertIn("if (DEMO_MODE)", body)
        self.assertLess(body.index("if (DEMO_MODE)"), body.index("fetch(\"/api/config\""))


if __name__ == "__main__":
    unittest.main()
