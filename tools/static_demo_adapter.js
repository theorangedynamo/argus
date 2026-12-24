/*
 * ARGUS static demo adapter.
 *
 * The public demo on Cloudflare Pages ships as plain files. This script is
 * injected into the static index.html before the app code and answers the
 * app's read-only /api/* fetches from the exported demo snapshot in ./data/.
 * It is intentionally small: no real router, DNS, or private data is reachable.
 */
(function () {
  "use strict";

  const nativeFetch = window.fetch.bind(window);
  const DATA_FILES = ["meta", "overview", "insights", "dns", "crowdsec", "config", "alerts", "mcp",
    "auth", "investigate_entities", "raw"];
  const loaded = (async () => {
    const responses = await Promise.all(DATA_FILES.map(name =>
      nativeFetch("/data/" + name + ".json", { cache: "no-store" }).then(r => {
        if (!r.ok) throw new Error("demo snapshot missing: " + name);
        return r.json();
      })));
    const data = {};
    DATA_FILES.forEach((name, i) => { data[name] = responses[i]; });
    data.spans = Object.keys(data.overview || {}).map(Number).filter(Number.isFinite)
      .sort((a, b) => a - b);
    return data;
  })();

  function json(status, body) {
    return new Response(JSON.stringify(body), {
      status: status,
      headers: { "Content-Type": "application/json", "Cache-Control": "no-store" }
    });
  }
  function clone(value) {
    return value == null ? value : JSON.parse(JSON.stringify(value));
  }
  function qsParam(params, key, fallback) {
    const value = params.get(key);
    return value === null || value === "" ? fallback : value;
  }
  function requestedRange(params, snapshotNow) {
    let from = parseInt(params.get("from"), 10);
    let to = parseInt(params.get("to"), 10);
    if (!Number.isFinite(from) || !Number.isFinite(to) || to <= from) {
      to = snapshotNow;
      from = to - 86400;
    }
    return { from: from, to: to, span: to - from };
  }
  function nearestSnapshot(map, span, spans) {
    if (!map) return null;
    if (map[String(span)]) return map[String(span)];
    let best = null;
    let bestDiff = Infinity;
    for (const candidate of spans) {
      const diff = Math.abs(candidate - span);
      if (diff < bestDiff) { best = candidate; bestDiff = diff; }
    }
    return best === null ? null : map[String(best)];
  }
  function lower(value) {
    return String(value == null ? "" : value).toLowerCase();
  }
  function includesTerm(value, term) {
    return lower(value).indexOf(term) !== -1;
  }
  function validIpv4(text) {
    // Match Python's ipaddress.IPv4Address: four decimal octets 0-255.
    const parts = String(text || "").split(".");
    if (parts.length !== 4) return false;
    return parts.every(p => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255);
  }

  // DNS tab payload: filter the exported query rows the same way the Python
  // service does, while totals/top lists stay the provider's cached summary.
  function buildDnsPayload(data, params) {
    const base = data.dns || {};
    const meta = data.meta || {};
    const snapshotNow = Number(meta.now) || Math.floor(Date.now() / 1000);
    const range = requestedRange(params, snapshotNow);
    const limit = Math.max(1, Math.min(500, parseInt(params.get("limit") || "100", 10) || 100));
    const search = qsParam(params, "search", "");
    const client = qsParam(params, "client", "");
    const verdict = qsParam(params, "verdict", "");
    const out = {
      generated_at: snapshotNow,
      enabled: !!base.enabled,
      config: base.config || {},
      providers: base.providers || [],
      status: base.status || {},
      summary: base.summary || null,
      top_blocked: base.top_blocked || [],
      top_queried: base.top_queried || [],
      top_clients: base.top_clients || [],
      filters: [],
      recent: [],
      series: [],
      tracked_from: base.tracked_from || null,
      search: search,
      client: client,
      verdict: verdict,
      stats_at: base.stats_at || 0
    };
    if (!out.enabled) return out;

    const activeSource = lower((out.config || {}).provider || "adguard");
    const raw = data.raw || {};
    const allRows = (raw.dns_queries || []).filter(row =>
      lower(row.source || "adguard") === activeSource &&
      Number(row.ts) >= range.from && Number(row.ts) <= range.to);

    const filterCounts = {};
    allRows.forEach(row => {
      if (row.verdict !== "blocked") return;
      const label = row.filter_name || row.reason || "Filtered";
      filterCounts[label] = (filterCounts[label] || 0) + 1;
    });
    out.filters = Object.keys(filterCounts).map(name => ({ name: name, hits: filterCounts[name] }))
      .sort((a, b) => b.hits - a.hits).slice(0, 10);

    const bucket = (range.to - range.from) <= 7 * 86400 ? 3600 : 86400;
    const buckets = {};
    allRows.forEach(row => {
      const slot = Math.floor(Number(row.ts) / bucket) * bucket;
      if (!buckets[slot]) buckets[slot] = { t: slot, blocked: 0, rewrite: 0 };
      if (row.verdict === "blocked" || row.verdict === "rewrite") buckets[slot][row.verdict]++;
    });
    out.series = Object.keys(buckets).map(Number).sort((a, b) => a - b).map(slot => buckets[slot]);

    const term = lower(search.trim());
    const matches = allRows.filter(row => {
      if (client && row.client_ip !== client) return false;
      if (verdict && row.verdict !== verdict) return false;
      if (!term) return true;
      return includesTerm(row.domain, term) || includesTerm(row.client_ip, term) ||
        includesTerm(row.client_name, term) || includesTerm(row.rule_text, term);
    }).sort((a, b) => Number(b.ts) - Number(a.ts)).slice(0, limit);

    const nameByClient = {};
    (raw.dns_queries || []).forEach(row => {
      if (row.client_ip && row.client_name && !nameByClient[row.client_ip]) {
        nameByClient[row.client_ip] = row.client_name;
      }
    });
    (out.top_clients || []).forEach(row => {
      if (row.client && row.name && !nameByClient[row.client]) nameByClient[row.client] = row.name;
    });
    out.recent = matches.map(row => {
      const copy = {
        ts: row.ts, client_ip: row.client_ip, client_name: row.client_name,
        domain: row.domain, qtype: row.qtype, verdict: row.verdict,
        reason: row.reason, filter_name: row.filter_name, rule_text: row.rule_text,
        answer: row.answer, upstream: row.upstream, elapsed_ms: row.elapsed_ms
      };
      if (!copy.client_name && nameByClient[copy.client_ip]) copy.client_name = nameByClient[copy.client_ip];
      return copy;
    });
    return out;
  }

  // Client-side Investigate for free-text queries over the exported synthetic
  // tables. IP/MAC queries use exact precomputed snapshots (so country and
  // filter enrichment match the Python backend).
  function textInvestigate(data, query) {
    const text = String(query || "").trim();
    const term = lower(text);
    const now = Number((data.meta || {}).now) || Math.floor(Date.now() / 1000);
    const raw = data.raw || {};
    const out = {
      q: text, now: now, kind: "text", limits: {},
      aiprotection: [], apps: [], rules: [], clients: [], iot: [],
      router_events: [], ai_domains: [], tailnet_devices: [], dns: [], crowdsec: []
    };
    if (!term) return out;

    out.aiprotection = (raw.aiprot_events || []).filter(row =>
      includesTerm(row.dst, term) || includesTerm(row.src, term))
      .sort((a, b) => Number(b.ts) - Number(a.ts)).slice(0, 60)
      .map(row => ({ ts: row.ts, type: row.type, mac: row.mac, src: row.src, dst: row.dst, severity: row.severity }));

    const appGroups = {};
    (raw.app_traffic || []).forEach(row => {
      if (!includesTerm(row.app, term) && !includesTerm(row.cat, term)) return;
      const key = [row.mac, row.app, row.cat].join("|");
      if (!appGroups[key]) appGroups[key] = { mac: row.mac, app: row.app, cat: row.cat, tx: 0, rx: 0 };
      appGroups[key].tx += Number(row.tx || 0);
      appGroups[key].rx += Number(row.rx || 0);
    });
    out.apps = Object.values(appGroups).sort((a, b) => (b.tx + b.rx) - (a.tx + a.rx)).slice(0, 30);

    out.rules = (raw.skynet_rules || []).filter(row =>
      includesTerm(row.entry, term) || includesTerm(row.target, term) || includesTerm(row.comment, term))
      .slice(0, 30)
      .map(row => ({ id: row.id, kind: row.kind, action: row.action, type: row.type,
        entry: row.entry, target: row.target, comment: row.comment }));

    out.clients = (raw.router_clients || []).filter(row =>
      includesTerm(row.name, term) || includesTerm(row.ip, term) || includesTerm(row.mac, term))
      .slice(0, 30)
      .map(row => ({ mac: row.mac, name: row.name, ip: row.ip, conn: row.conn, online: row.online }));

    out.iot = (raw.skynet_iot || []).filter(row =>
      includesTerm(row.name, term) || includesTerm(row.ip, term) || includesTerm(row.mac, term))
      .slice(0, 30)
      .map(row => ({ ip: row.ip, mac: row.mac, name: row.name, state: row.state, blocked: row.blocked }));

    out.router_events = (raw.router_events || []).filter(row => includesTerm(row.message, term))
      .sort((a, b) => Number(b.ts) - Number(a.ts)).slice(0, 40)
      .map(row => ({ ts: row.ts, category: row.category, severity: row.severity, message: row.message }));

    const aiDomains = {};
    (raw.aiprot_events || []).forEach(row => {
      if (includesTerm(row.dst, term)) aiDomains[row.dst] = (aiDomains[row.dst] || 0) + 1;
    });
    out.ai_domains = Object.keys(aiDomains).map(dst => ({ dst: dst, count: aiDomains[dst] }))
      .sort((a, b) => b.count - a.count).slice(0, 20);

    out.tailnet_devices = (raw.tailnet_devices || []).filter(device => {
      const hay = [device.hostname, device.dns_name, device.os].concat(device.ips || [], device.tags || [])
        .map(lower).join(" ");
      return hay.indexOf(term) !== -1;
    }).slice(0, 20).map(device => ({
      hostname: device.hostname, dns_name: device.dns_name, ips: device.ips, ip: device.ip,
      os: device.os, online: device.online, last_seen: device.last_seen, tags: device.tags,
      routes: device.routes, exit_node: device.exit_node
    }));

    out.dns = (raw.dns_queries || []).filter(row =>
      includesTerm(row.domain, term) || includesTerm(row.client_name, term) ||
      includesTerm(row.client_ip, term) || includesTerm(row.filter_name, term) ||
      includesTerm(row.rule_text, term) || includesTerm(row.reason, term) ||
      includesTerm(row.answer, term))
      .sort((a, b) => Number(b.ts) - Number(a.ts)).slice(0, 50)
      .map(row => ({
        ts: row.ts, client_ip: row.client_ip, client_name: row.client_name,
        domain: row.domain, qtype: row.qtype, verdict: row.verdict,
        reason: row.reason, filter_name: row.filter_name, rule_text: row.rule_text,
        answer: row.answer, upstream: row.upstream
      }));
    out.crowdsec = ((data.crowdsec && data.crowdsec.decisions) || []).filter(row =>
      [row.value, row.scenario, row.origin, row.type, row.scope].map(lower).join(" ").indexOf(term) !== -1
    ).slice(0, 30);
    return out;
  }

  function investigatePayload(data, query) {
    const text = String(query || "").trim();
    const now = Number((data.meta || {}).now) || Math.floor(Date.now() / 1000);
    if (!text) return { error: "empty query" };
    const entities = data.investigate_entities || {};
    const macLike = /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(text);
    const ipLike = validIpv4(text);
    if (ipLike || macLike) {
      const key = macLike ? text.toUpperCase() : text;
      const exact = entities[key];
      if (exact) {
        const copy = clone(exact);
        copy.now = now;
        return copy;
      }
      if (ipLike) {
        return { q: text, now: now, kind: "ip", limits: {}, ip: text, country: "", totals: {},
          first: null, last: null, ports: [], recent: [], aiprotection: [], rules: [],
          clients: [], iot: [], filters: [], name: "", dns: [] };
      }
      return { q: text, now: now, kind: "mac", limits: {}, mac: text.toUpperCase(),
        clients: [], aiprotection: [], events: [], iot: [], dns: [] };
    }
    return textInvestigate(data, text);
  }

  async function handleApi(pathname, params, method, rawInput, init) {
    const data = await loaded;
    const list = (name) => data[name];
    if (method !== "GET") {
      // Connection method is a view-only toggle in the demo: let the pull/push
      // areas expand and contract like the real app, without persisting.
      if (method === "POST" && pathname === "/api/config") {
        let body = {};
        try {
          const raw = (init && init.body) || "";
          if (typeof raw === "string" && raw) body = JSON.parse(raw);
        } catch (e) { body = {}; }
        const keys = Object.keys(body || {});
        if (keys.length === 1 && keys[0] === "connection_mode" &&
            (body.connection_mode === "pull" || body.connection_mode === "push")) {
          const payload = clone(data.config);
          payload.ok = true;
          payload.config = payload.config || {};
          payload.config.connection_mode = body.connection_mode;
          if (data.config && data.config.config) data.config.config.connection_mode = body.connection_mode;
          return json(200, payload);
        }
      }
      return json(403, { ok: false, error: "demo mode is read-only" });
    }
    switch (pathname) {
      case "/api/auth": return json(200, list("auth"));
      case "/api/config": return json(200, list("config"));
      case "/api/alerts": return json(200, list("alerts"));
      case "/api/mcp": return json(200, list("mcp"));
      case "/api/health":
      case "/healthz": return new Response("ok", { status: 200, headers: { "Content-Type": "text/plain" } });
      case "/api/overview": {
        const range = requestedRange(params, Number((data.meta || {}).now) || 0);
        const payload = nearestSnapshot(data.overview, range.span, data.spans);
        if (!payload) return json(503, { error: "collecting" });
        return json(200, clone(payload));
      }
      case "/api/insights": {
        const tab = params.get("tab") || "traffic";
        const range = requestedRange(params, Number((data.meta || {}).now) || 0);
        const tabMap = data.insights[tab];
        const payload = nearestSnapshot(tabMap, range.span, data.spans);
        if (!payload) return json(400, { error: "unknown tab" });
        return json(200, clone(payload));
      }
      case "/api/dns": return json(200, buildDnsPayload(data, params));
      case "/api/crowdsec": return json(200, clone(data.crowdsec || {}));
      case "/api/crowdsec/feed": return new Response("", { status: 200, headers: { "Content-Type": "application/x-ndjson" } });
      case "/api/investigate": {
        const result = investigatePayload(data, qsParam(params, "q", ""));
        return json(result && result.error ? 400 : 200, result);
      }
      case "/api/export":
        return json(403, { ok: false, error: "exports are unavailable in the static demo" });
      default:
        return json(404, { error: "not found" });
    }
  }

  window.fetch = async function (input, init) {
    const rawUrl = typeof input === "string" ? input : (input && input.url) || "";
    const url = new URL(rawUrl, location.origin);
    if (!url.pathname.startsWith("/api/") && url.pathname !== "/healthz") return nativeFetch(input, init);
    const method = String((init && init.method) || (input && input.method) || "GET").toUpperCase();
    const params = url.searchParams;
    // Forward the body-free request into our static handler; never hit a real API.
    return handleApi(url.pathname, params, method, input, init);
  };

  // Exports are anchors, not fetch calls; give a clear message in the static demo.
  document.addEventListener("click", function (event) {
    const link = event.target && event.target.closest ? event.target.closest('a[href^="/api/export"]') : null;
    if (link) {
      event.preventDefault();
      window.alert("Exports are unavailable in the static public demo. Install ARGUS to export your own data.");
    }
  });
})();
