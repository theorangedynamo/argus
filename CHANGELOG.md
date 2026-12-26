# Changelog

## 1.0.23 - 2026-12-25

- CrowdSec event push built into ARGUS (optional): Setup → CrowdSec adds machine id, write-only machine password, repeat threshold (default 30 inbound blocks per 60 s) and cooldown (default 600 s). Every 30 s ARGUS detects repeat inbound attackers in its own event store and POSTs alerts (`crowdsecurity/argus-inbound-repeat`, `remediation: true`) to the CrowdSec LAPI with a machine JWT, so CrowdSec's default profile creates a local ban — no bridge container, log file, parser or custom scenario.
- Protection tab shows push status (on/off, alerts sent, last success or error); `/api/config` exposes push config/status with secrets write-only.
- New **CrowdSec integration setup guide** on the Setup tab (Docker stack, Caddy collection, bouncer key, machine login, blocklist mirror → Skynet) and a matching Part 4 guide on the public setup page; troubleshooting notes and docs updated.
- Added tests for push config validation, repeat-source detection (threshold + non-global skip), alert payload shape and cooldown dedupe (suite now 29 tests).
- Setup tab sections are collapsible (collapsed by default, click the header to expand) with an enabled (green) / not-enabled (orange) indicator dot per section.
- Setup tab opens with the **Status** section expanded; "Configuration" is renamed **Connect ARGUS to your router**.
- Setup tab: removed the "Troubleshooting (SSH method)" section; moved the **Router setup** guide directly under **Connect ARGUS to your router**.
- **Update tab: CrowdSec version check** — when CrowdSec is enabled, ARGUS reads the engine version from its Prometheus metrics (`http://<lapi-host>:6060/metrics`, optional Metrics URL in Setup → CrowdSec) and compares it with the latest CrowdSec GitHub release (6h cache). Adds a CrowdSec card to the Update tab, includes it in the amber update dot and the "Software updates available" alert rule, and exposes `crowdsec_update` in `/api/config`. Setup guide shows the `6060:6060` port.

## 1.0.22 - 2026-12-24

- Phase 2B: read-only `/api/crowdsec/feed` NDJSON endpoint for inbound Skynet events; BOSGAME CrowdSec bridge writes the feed to `/argus-logs/argus.log` with a custom `crowdsecurity/argus-logs` parser and `crowdsecurity/argus-inbound-repeat` scenario (no bouncer).
- Feed starts at the current tail and advances by event id; no router/Skynet changes. Added feed test (suite now 26 tests).

## 1.0.21 - 2026-12-24

- Optional read-only CrowdSec LAPI integration (`crowdsec_service.py`): Setup panel, active decisions on Protection, Investigate correlation, MCP read tools (`argus_crowdsec_summary`, `argus_list_crowdsec_decisions`).
- ARGUS never creates CrowdSec decisions, calls bouncers or changes firewall/router rules; bouncer API key is write-only and stored mode `600`.
- Added tests (now 25) and demo/static-demo CrowdSec decisions; docs updated.

## 1.0.20 - 2026-12-24

- Protection MAC→hostname mapping now reads all `devices.txt` shapes (manual custom names, DHCP lease hostnames and the router's JS device list) and lets router client names win, so top devices resolve known hosts instead of showing bare MACs.

## 1.0.19 - 2026-12-24

- Protection tab maps AiProtection MACs to router client names/hostnames (falling back to `devices.txt` names), showing Top devices as `Hostname · MAC` and Recent events as `Hostname MAC`.
- Added regression test for MAC→hostname mapping (suite now 22 tests).

## 1.0.18 - 2026-12-24

- Overview traffic chart: the "hide list noise" checkbox is now labelled "Hide Firewall / List drops" with a tooltip explaining that it removes the Firewall / List drops series so inbound, outbound, invalid and IoT traffic are easier to see (totals and tables unchanged).
- Activity Banned Set Growth ticker now says counters are parsed from Skynet's log summaries (matches the v1.0.17 syslog source).

## 1.0.17 - 2026-12-24

- Fixed the Activity tab's Banned Set Growth chart staying empty on Skynet v9: the `[#] IPs / Ranges Banned` summary moved from Skynet's audit log to router syslog, so ARGUS now turns every syslog summary line into a ban-counter snapshot (IPs, ranges, inbound, outbound) with timestamp and dedupe.
- Legacy ban-counter rows imported from the old audit log with epoch 0 are no longer the only data source; existing router syslog history is backfilled once at startup so the chart fills with recent days immediately.
- Added a regression test for syslog ban-counter parsing, backfill and dedupe (suite now 21 tests).

## 1.0.16 - 2026-12-24

- Weekly debug-loop fixes: DNS range/limit edge cases (explicit zero timestamps and limits), leaked DNS file handles, read-only MCP tokens no longer list write tools, strict boolean parsing for notification/MCP settings, malformed AdGuard rules guarded.
- Demo connection-method preview works without returning 403; static adapter parity fixes (POST parsing, DNS limit, empty investigate, IPv4 validation, `/healthz`).
- Fixed installer copy list to include the DNS and MCP modules; updated code-style docs check; added regression tests (suite now 20 tests).

## 1.0.15 - 2026-12-21

- Demo mode keeps Setup and Notify controls interactive so connection-method sections, cleanup fields, DNS provider fields and notification cards expand/collapse like the real app; writes still return 403 and are not saved.
- Updated the demo banner to say controls are interactive for preview and changes are not saved.
- Added the static Cloudflare Pages demo build (`tools/build_static_demo.py` + `tools/static_demo_adapter.js`) with local connection-method preview switching.

## 1.0.14 - 2026-12-20

- Tailnet summary cards use a proper 4-column desktop / 2x2 phone grid; long collector names, tailnet suffixes and IPs wrap inside their tiles instead of overflowing.
- On phones, the Tailnet device table becomes stacked device cards with labelled rows (Tailnet IP, OS, Status, Last seen, Tags / routes, Traffic), so nothing is clipped or needs horizontal scrolling.
- Desktop Tailnet table and cards layout unchanged.

## 1.0.13 - 2026-12-20

- Pi-hole v6 is now a live DNS provider alongside AdGuard Home: Setup provider choice, read-only `/api` auth (cached session), stats, blocklists, query log, top blocked domains/clients, filter breakdown and Investigate search.
- Pi-hole password is write-only; Pi-hole GitHub release check feeds the Update tab and the Software updates available alert rule.
- Switching DNS providers clears the previous product's password and isolates stored DNS rows by source in the DNS tab.
- Pi-hole auth retries with cached sessions, friendly rate-limit errors, and URL normalization for `/admin` or `/api` suffixes.
- Footer trimmed to ARGUS name and Built by theorangedynamo; About page keeps the credit and project details.
- Docs and README updated for Pi-hole v6.

## 1.0.12 - 2026-12-19

- Setup → Storage & cleanup now has its own **Automatic cleanup** enable/disable box and **Delete records older than** dropdown with the same presets as Purge old data: 30, 90, 180, 365 (1 year), 730 (2 years), 1825 (5 years) or custom 1–3650 days.
- Cleanup defaults to 1 year (365 days) unless changed; custom values persist across reloads.
- Added **Save cleanup settings** in Storage & cleanup and removed the duplicate cleanup controls from the router connection panel.
- Auto cleanup runs once a day and keeps current-state tables; docs updated.

## 1.0.11 - 2026-12-19

- About → What ARGUS builds on now includes AdGuard Home DNS filtering and software release feeds/Update tab rows.
- Notify adds a **Software updates available** alert rule covering ARGUS, Skynet, TAILMON, Asuswrt-Merlin stable and the enabled DNS source.
- Setup adds **MCP server — AI access**: bearer tokens (shown once, hashed, labelled, revocable), read-only or read+write scopes, enable/disable, endpoint copy, tool list and recent-call audit.
- New MCP endpoint `/mcp` (Streamable HTTP JSON-RPC) with 8 read tools: status, overview, investigate, events, DNS summary, clients, alerts, update status.
- MCP action tools: ack/tag alert, save/list/delete investigation notes (require read+write token; ARGUS-local only).
- New Notify channel **AI agent webhook**: HMAC-SHA256 signed JSON alert payload with alert_id, rule_id, severity, data, dashboard_url and mcp_endpoint.
- Bug-check fixes: SQLite thread-safe MCP action writes, token reveal cleared on revoke/disable, DNS verdict validation, string ack handling.

## 1.0.10 - 2026-12-19

- DNS tab top clients now show the hostname next to each IP, using ARGUS router client/device names and stored AdGuard names as fallback.
- Recent IoT Blocks now includes a hostname column.
- Protection tab removes the Router & firmware and Skynet posture cards; versions live on the Update tab.
- Investigate now searches DNS blocks for IP, MAC and text queries, and results can be filtered by type: Skynet, DNS blocks, AiProtection, Clients, IoT, Apps, Rules, Router events and Tailnet.
- Installer and Docker image include `dns_service.py` in the source check/copy list.

## 1.0.9 - 2026-12-19

- New **DNS** tab and read-only AdGuard Home integration: summary cards, top blocked domains, top clients, blocked-by filter/reason, recent query table with search and verdict filters, and Setup → DNS filtering configuration.
- Provider abstraction with Pi-hole and Diversion shown as **Coming soon**; only one DNS source can be enabled at a time.
- Update tab now shows the enabled and configured DNS source (AdGuard Home) with current/latest version and release link; hidden for disabled or unintegrated DNS products.
- About credits now include AdGuard Home, Pi-hole and Diversion, arranged four tiles per row.
- Demo mode no longer runs the ARGUS GitHub release check; synthetic demo update state avoids DNS lookup errors.
- Bug-check fixes: connection changes clear stale DNS status/stats, version check runs after a successful poll, search/filter and disabled-state handling verified.

## 1.0.8 - 2026-12-18

- Update tab now tracks Asuswrt-Merlin stable firmware for the router model, using only the Latest release block on asuswrt-merlin.net (beta and unsupported builds ignored).
- Adds an Asuswrt-Merlin card with current/latest stable versions, build-suffix comparison, check status and a changelog link.
- Bug-check fixes: picks the highest stable build if a model has multiple variants, refreshes when the router model or installed firmware changes, handles 3- and 4-digit firmware branches, and shows a clear checks-off state.
- Setup label and documentation updated for Skynet, TAILMON and Asuswrt-Merlin updates.

## 1.0.7 - 2026-12-18

- Refresh the ARGUS release check immediately after upgrading so the Update tab never shows an older cached latest version.

## 1.0.6 - 2026-12-18

- Added a dedicated **Update** tab showing current and latest versions for ARGUS, Skynet and TAILMON, with status badges, check times and links to release/project pages.
- Added an amber dot on the Update tab when any product is out of date; removed update banners and header pills from Overview.
- Added TAILMON version detection from the router's `/jffs/scripts/tailmon.sh` and a six-hour TAILMON upstream check.
- Setup checkbox renamed to **Skynet & TAILMON updates**; docs updated.

## 1.0.5 - 2026-12-18

- Code review hardening: rightmost-hop XFF handling and per-peer login throttle, Turnstile gate on POSTs, bounded gzip push decompression, atomic temp files and locked config writes, handler timeout, random push inbox names.
- Performance: cached auth state and device names, chunked event sync, fewer duplicate UI config fetches, debounced table observer, resize and search work.
- Frontend: 401 responses redirect to login, stricter HTML escaping, password-change placeholder clarified.
- Docs: updated login/TLS wording across README, setup, product info and troubleshooting; added code-style and review standards; CI checks auth.py.

## 1.0.4 - 2026-12-18

- Show 20 asterisks in notification credential fields when a secret is already configured.
- Add optional admin login: turn it on in Setup → Access control, create an admin username and password with a live strength meter (Very weak / Weak / Good / Strong), and confirm the password twice. Minimum accepted strength is Good.
- Protect the dashboard and APIs with a signed session cookie when login is enabled; add `/login`, logout, password change, turn-off, and login throttling. Login stays off by default.
- Store the admin password as a salted scrypt hash in `data/auth.json` (mode 600); demo mode ignores login and stays read-only.

## 1.0.3 - 2026-12-18

- Show the current ARGUS version in the dashboard header and check the latest GitHub release every 6 hours.
- Show a yellow exclamation when a newer release exists; clicking it opens the Setup tab at "Updating? Run this."
- Add update instructions for the one-line installer and Docker Compose.

## 1.0.2 - 2026-12-18

- Add `install.sh`, a one-line bare-metal installer for Raspberry Pi and other Linux servers.
- Move ARGUS installation steps to the public setup page, including curl and Docker Compose methods.
- Keep the in-app Setup tab focused on connecting ARGUS to the router.

## 1.0.1 - 2026-12-17

- Keep maintainer credit and copyright on the `theorangedynamo` handle only.
- Clarify that ARGUS stays read-only on your network.
- Stretch the tab row to align with the full content width.

## 1.0.0 - 2026-12-17

First public release.

- Self-hosted firewall analytics dashboard for ASUS routers running
  Asuswrt-Merlin and Skynet.
- Long-term SQLite history, traffic and attacker views, world map, device
  activity, AiProtection, Traffic Analyzer, router events, Tailscale and
  investigation views.
- Notifications, alert rules, digests, exports and a read-only demo mode.
- Pull and router-push collection modes.
- Docker Compose examples and setup documentation.
