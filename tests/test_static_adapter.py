"""Static public-demo adapter tests (run the browser adapter in Node with a shim).

The adapter is plain browser JavaScript; these tests load it with a minimal
window/document shim and synthetic /data JSON so parity bugs are caught without
a real browser or the network. Skipped when Node.js is unavailable.
"""
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ADAPTER = ROOT / "tools" / "static_demo_adapter.js"
NODE = shutil.which("node")

HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
const adapterPath = process.argv[2];
const rows = [];
for (let i = 0; i < 150; i++) {
  rows.push({ ts: 1000 + i, client_ip: "192.0.2.5", client_name: "demo", domain: "ads.example",
    qtype: "A", verdict: "blocked", reason: "FilteredBlackList", filter_name: "Demo filter",
    rule_text: "||ads.example^", answer: "0.0.0.0", upstream: "", elapsed_ms: 1.5, source: "adguard" });
}
const data = {
  meta: { now: 2000 },
  overview: { "3600": { ok: true } },
  insights: { traffic: { "3600": { ok: true } } },
  dns: { enabled: true, config: { provider: "adguard", connection_mode: "pull" }, providers: [],
    status: {}, summary: { queries: 10, blocked: 5, block_rate: 50 }, top_blocked: [], top_queried: [],
    top_clients: [], tracked_from: 1000, stats_at: 1000 },
  config: { ok: false, demo: true, config: { connection_mode: "pull" } },
  alerts: { ok: true }, mcp: { ok: true }, auth: { ok: true },
  investigate_entities: {}, raw: { dns_queries: rows, aiprot_events: [], app_traffic: [],
    skynet_rules: [], router_clients: [], skynet_iot: [], router_events: [], tailnet_devices: [] }
};
const nativeFetch = async (url) => {
  const match = String(url).match(/\/data\/([a-z_]+)\.json$/);
  if (!match) return new Response("not found", { status: 404 });
  return new Response(JSON.stringify(data[match[1]] || {}), { status: 200,
    headers: { "Content-Type": "application/json" } });
};
const window = { fetch: nativeFetch };
const document = { addEventListener() {} };
const location = { origin: "https://demo.example" };
const sandbox = { window, document, location, fetch: nativeFetch, Response, URL, console,
  JSON, Object, Array, Math, Number, String, parseInt, isFinite };
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(adapterPath, "utf8"), sandbox);
(async () => {
  const out = {};
  let r = await window.fetch("/api/dns?from=1&to=2000");
  out.dnsDefault = await r.json();
  r = await window.fetch("/api/dns?from=1&to=2000&limit=500");
  out.dnsAll = await r.json();
  r = await window.fetch("/api/investigate?q=");
  out.investigateEmptyStatus = r.status;
  r = await window.fetch("/api/investigate?q=999.999.999.999");
  out.investigateBadIp = await r.json();
  r = await window.fetch("/api/investigate?q=192.0.2.5");
  out.investigateGoodIp = await r.json();
  r = await window.fetch("/api/config", { method: "POST" });
  out.postNoBodyStatus = r.status;
  r = await window.fetch("/api/config", { method: "POST",
    headers: { "Content-Type": "application/json" }, body: JSON.stringify({ connection_mode: "push" }) });
  out.postMode = { status: r.status, body: await r.json() };
  r = await window.fetch("/healthz");
  out.health = { status: r.status, text: await r.text() };
  console.log(JSON.stringify(out));
})().catch(e => { console.error(e); process.exit(1); });
"""


@unittest.skipUnless(NODE, "node is required for static adapter tests")
class StaticAdapterTests(unittest.TestCase):
    def run_adapter(self):
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as fh:
            fh.write(HARNESS)
            harness = fh.name
        try:
            proc = subprocess.run([NODE, harness, str(ADAPTER)], capture_output=True, text=True, timeout=30)
        finally:
            Path(harness).unlink(missing_ok=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        import json
        return json.loads(proc.stdout)

    def test_dns_default_limit_matches_python(self):
        out = self.run_adapter()
        self.assertEqual(len(out["dnsDefault"]["recent"]), 100)
        self.assertEqual(len(out["dnsAll"]["recent"]), 150)

    def test_investigate_status_and_ip_parity(self):
        out = self.run_adapter()
        self.assertEqual(out["investigateEmptyStatus"], 400)
        self.assertEqual(out["investigateBadIp"]["kind"], "text")
        self.assertEqual(out["investigateGoodIp"]["kind"], "ip")

    def test_post_config_without_body_is_403_not_a_crash(self):
        out = self.run_adapter()
        self.assertEqual(out["postNoBodyStatus"], 403)
        self.assertEqual(out["postMode"]["status"], 200)
        self.assertEqual(out["postMode"]["body"]["config"]["connection_mode"], "push")

    def test_healthz_is_served_by_adapter(self):
        out = self.run_adapter()
        self.assertEqual(out["health"], {"status": 200, "text": "ok"})


if __name__ == "__main__":
    unittest.main()
