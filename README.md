# ARGUS: Analytics, Router, Gateway, Unified Security

**Firewall analytics for ASUS routers.**

Built for people with a supported ASUS router who want a simple way to keep tabs on their internet
traffic, ARGUS is a self-hosted dashboard that watches your home router's firewall and shows you, in
plain English, what it has been blocking and what has been trying to get in. It turns your router's short-lived
security logs into a long-term history you can actually browse: attacks over time, where they come
from, which devices are being targeted, what the router's built-in protection caught, and who is on
your network.

No accounts, no cloud service, no ads, no tracking, and no data
leaving your house. It is an independent project and is **not affiliated with or endorsed by** the
Skynet project (Adamm00), Asuswrt-Merlin, ASUS or Trend Micro.

> **Requirements:** an ASUS router running [Asuswrt-Merlin](https://www.asuswrt-merlin.net/) with the
> [Skynet](https://github.com/Adamm00/IPSet_ASUS) firewall add-on (v9) installed, plus SSH access and a
> writable USB partition for Skynet. ARGUS is read-only and never changes a firewall rule.

For those with a supported ASUS router who want a simple way to keep tabs on their internet traffic,
ARGUS fits right alongside Skynet. It also supports Tailscale when your router is used as an exit node:
ARGUS reads the router's Tailscale client and shows tailnet devices and traffic on the Tailnet tab.
To install and monitor Tailscale on an Asuswrt-Merlin router, see [TAILMON](https://github.com/ViktorJp/TAILMON).

### Supported routers

ARGUS reads Skynet's data, so it runs on the same routers that Asuswrt-Merlin and Skynet support. Skynet's
developer notes call for a supported ASUS router running Asuswrt-Merlin, with IPSet 6 or 7, SSH access
and a writable USB partition. The [Asuswrt-Merlin developer's Supported Devices list](https://github.com/Asuswrt-Merlin/asuswrt-merlin.ng/wiki/Supported-Devices)
is the source for the models below.

| Series | Asuswrt-Merlin main firmware | Gnuton's Asuswrt-Merlin fork |
|---|---|---|
| RT-AX | RT-AX88U, RT-AX58U v1, RT-AX3000 v1, RT-AX86U, RT-AX86S, RT-AX68U, RT-AX86U Pro, RT-AX88U Pro | RT-AX82U v1, RT-AX82U v2, RT-AX92U, RT-AX58U v2, RT-AX5400 |
| RT-BE | RT-BE96U, RT-BE86U, RT-BE88U, RT-BE7200, RT-BE92U, RT-BE58 Go | RT-BE58U, RT-BE82U, RT-BE82M |
| GT | GT-AX11000, GT-AX11000 Pro, GT-AXE11000, GT-AX6000, GT-AXE16000, GT-BE98 Pro, GT-BE19000AI | GT-BE98, GT-BE25000 |
| ZenWiFi | ZenWiFi Pro XT12 | ZenWiFi XT8, RT-AX95Q v1, ZenWiFi ET8, RT-AXE95Q |
| TUF | Not listed | TUF-AX5400 v1, TUF-AX3000 v1, TUF-AX3000 v2 |
| DSL | Not listed | DSL-AC68U, DSL-AX82U, DSL-AX5400 |

If your model is not in this table, it is not supported by Asuswrt-Merlin (mainline or Gnuton's fork), so
it will not work with ARGUS. TAILMON runs on the same router family with Entware installed.

## Screenshots

Every screenshot below uses fictional demo data. The interface is the real thing.

**Overview, dark and light mode**

| Dark | Light |
|---|---|
| ![ARGUS overview in dark mode](docs/screenshots/overview-dark.png) | ![ARGUS overview in light mode](docs/screenshots/overview-light.png) |

**More pages (dark mode)**

| | |
|---|---|
| **Traffic:** bytes blocked, protocols, flags, interfaces and a day-by-hour heatmap<br>![ARGUS Traffic tab](docs/screenshots/traffic-dark.png) | **Attackers:** ranked sources, repeat offenders and port scanners<br>![ARGUS Attackers tab](docs/screenshots/attackers-dark.png) |
| **Lists & Rules:** feed health, country zones and manual rules<br>![ARGUS Lists and Rules tab](docs/screenshots/lists-dark.png) | **Activity:** audit log, banned-set growth and settings changes<br>![ARGUS Activity tab](docs/screenshots/activity-dark.png) |
| **IoT:** the Skynet IoT device registry and recent IoT blocks<br>![ARGUS IoT tab](docs/screenshots/iot-dark.png) | **Protection:** AiProtection events, top targets and router security posture<br>![ARGUS Protection tab](docs/screenshots/protection-dark.png) |
| **Apps:** Traffic Analyzer DPI by app, category and device<br>![ARGUS Apps tab](docs/screenshots/apps-dark.png) | **Clients:** Wi-Fi and wired devices with new-device alerts<br>![ARGUS Clients tab](docs/screenshots/clients-dark.png) |
| **Events:** router syslog with categories and text search<br>![ARGUS Events tab](docs/screenshots/events-dark.png) | **Tailnet:** Tailscale devices, tailnet IPs and online status<br>![ARGUS Tailnet tab](docs/screenshots/tailnet-dark.png) |
| **Investigate:** search any IP, device, domain or Tailscale name<br>![ARGUS Investigate tab](docs/screenshots/investigate-dark.png) | **Setup:** connect to your router and control retention<br>![ARGUS Setup tab](docs/screenshots/setup-dark.png) |
| **About:** what ARGUS builds on, supported routers, credits and acknowledgements<br>![ARGUS About tab](docs/screenshots/about-dark.png) | |

## Documentation

- [Getting started](docs/getting-started.md): from a supported ASUS router to a running dashboard.
- [Setup and configuration](docs/setup.md): Docker Compose, every setting, pull and push modes, Tailscale, backups and upgrades.
- [Web UI guide](docs/webui.md): every tab explained with screenshots.
- [Troubleshooting](docs/troubleshooting.md): Docker, SSH, Skynet data, push mode, Tailscale and storage problems.

## What it does

* **See what the firewall is blocking.** Inbound attacks, outbound blocks, invalid traffic and
  firewall/list events on one timeline for the last 24 hours, week, month, quarter or any date range
  you pick.
* **Put attacks on the map.** A world map of where inbound attacks come from, ranked by country.
* **Find out who keeps knocking.** The top sources hitting your router, the country they come from,
  the port they probed, and why they were blocked (malware feed, country block, manual rule, etc.).
* **Watch the devices on your network.** Wi-Fi and wired clients, signal strength, which band they
  are on, and a flag for new devices that show up. Handy for spotting something that shouldn't be
  there.
* **See the router's built-in protection at work.** Trend Micro AiProtection blocks (malicious sites,
  botnet command and control, vulnerability protection) plus a quick security posture panel.
* **See what apps are using your bandwidth.** The router's Traffic Analyzer (DPI) totals, top apps,
  top categories and a per-device breakdown.
* **Catch important router events.** Login failures, configuration changes and firewall messages in
  one searchable feed.
* **Answer "who or what is this?"** Click any IP address, device or domain to open a side panel that
  ties together everything ARGUS knows about it.
* **Keep a real history.** The router itself only remembers about three days. ARGUS remembers up to
  10 years (default: 1 year, automatically cleaned up) so you can look back at last month or last
  season.
* **Export what you find.** One click for CSV or JSON of attackers, traffic, block events, clients,
  router events and settings changes.
* **See your Tailscale tailnet too.** If the router runs Tailscale, ARGUS reads its status over SSH
  in pull mode or from the push agent in push mode; a snapshot file or mounted Tailscale socket also
  works. The **Tailnet** tab lists your devices, whether they are online, their tailnet IPs, OS,
  routes, exit-node flags and router-side traffic stats. Tailnet addresses in searches and client
  lists show the device name instead of an anonymous 100.x address, and an optional tailnet-only
  guard keeps the page restricted to Tailscale clients.
* **Get notified when something matters.** Optional alerts for outbound blocks, port scans, attack
  spikes, new clients, AiProtection events, router and Tailscale problems, update availability and
  unhealthy feeds. Send them through Pushover, ntfy, a webhook, SMTP email or Telegram, with quiet
  hours, per-rule channels and daily or weekly digests.
* **Use it anywhere.** Dark and light themes, works on your phone, and a Setup tab so you can
  configure it from the browser.

## What makes it amazing

* **It remembers what your router forgets.** A router's own log rolls over in days. ARGUS saves the
  history on your own hardware, with sensible automatic cleanup and a one-click purge when you want
  it gone.
* **It explains the why, not just the what.** Every blocked address is tagged with the feed, country
  zone or rule that blocked it, so you can tell a malware hit from a manual block and spot when a
  block list is causing collateral damage.
* **The whole story in one place.** Firewall blocks, router protection alerts, traffic by app,
  network devices and system events normally live in different corners of the router UI. ARGUS
  brings them together and lets you search across all of them at once.
* **It's private.** Everything runs in a small container on your own machine with its own local
  database. No account, no subscription, no third-party scripts, no tracking, no data sold or
  shared. The only optional outside lookups are a weekly public country-IP list and an optional
  (off by default) free Shodan check of your home's public IP.
* **Small and boring to run.** One container, one SQLite file, no database server to maintain.
  Point it at your router, press start, and forget about it until you're curious.

## The tabs

| Tab | What you get |
|---|---|
| **Overview** | Headline numbers, activity chart, attack-origin map, top attackers, countries and ports, WAN exposure and router status |
| **Traffic** | Blocked and outbound traffic over time, per-interface breakdown |
| **Attackers** | Ranked inbound sources with country, reason and hit count |
| **Lists & Rules** | The ban lists, country zones and manual rules Skynet is enforcing |
| **Activity** | Skynet's own log and a timeline of settings changes |
| **IoT** | The Skynet IoT registry (devices and their traffic state) |
| **Protection** | AiProtection events plus a router security posture panel (firmware, signatures, protections on/off) |
| **Apps** | Traffic Analyzer (DPI): top apps, categories, devices and bandwidth over time |
| **Clients** | Wi-Fi and wired devices, connection details, and new-device alerts |
| **Events** | Router syslog in one feed, filterable by category and text |
| **Tailnet** | Tailscale devices, online status, tailnet IPs, OS, routes/exit nodes and relay |
| **Investigate** | Search across everything; click any IP, device, domain or Tailscale name for a detail panel; export buttons |
| **Setup** | Connect to your router, test the connection, Tailscale access, retention and purge controls |
| **Notify** | Notification channels, alert rules, quiet hours, daily/weekly digests and the recent alert log |
| **About ARGUS** | What ARGUS is, how it fits with Skynet, credits and acknowledgements |

## A note on data

ARGUS only sees **blocked traffic and the router's own logs**. Skynet does not log allowed traffic,
and ARGUS does not inspect your browsing. Countries come from the public ipdeny IP-to-country zones.
The optional Shodan check asks Shodan's free InternetDB about your router's public IP. It is off by
default and can be toggled in the Setup tab. Nothing else leaves your home network.

## For the technically curious

Everything below is for setting up and understanding how it works under the hood. If you just want
to use the dashboard, the sections above are all you need.

### How it works

One small Python container (standard library only) with two background jobs:

- **Collector** (every 30 s): over SSH it takes a consistent snapshot of Skynet's live SQLite
  `history.db`, reads DHCP leases and the device list, and pulls the ban lists/country zones so each
  source IP can be labelled with the filters that cover it. Optionally, an hourly Shodan InternetDB
  lookup reports WAN exposure.
- **Long-term store** `data/skynet.db`: mirrors Skynet's event and hourly tables, keeps settings
  history and per-day rollups. Retention is `retention_days` (1 to 3650, default 365) with automatic
  cleanup on by default; a purge action deletes old rows and reclaims space.
- **HTTP server** on `:8099`: serves the single-page dashboard, `/world.js` (embedded Natural Earth
  country outlines, no CDN), the JSON APIs and `/healthz`.

### Setup

The **Setup** tab configures the router connection without rebuilding the image. Settings live in
`data/config.json` and override the environment defaults:

| Field | Env default | Notes |
|---|---|---|
| `router_host` | `ROUTER_HOST` (`192.168.1.1`) | Router IP or hostname |
| `ssh_port` | `ROUTER_SSH_PORT` (`22`) | Router SSH port |
| `ssh_user` | `ROUTER_USER` (`admin`) | Router login name |
| `ssh_key` | `SSH_KEY` (`/ssh/argus_key`) | Private key path in the container; or paste a key in the tab |
| `skynet_dir` | `SKYNET_DIR` (blank = auto) | Skynet folder on the router; auto-detected from the `firewall-start` hook or `/tmp/mnt/*/skynet/history.db` |
| `pull_interval` | `PULL_INTERVAL` (`30`) | Snapshot interval, 5 to 3600 s |
| `lists_interval` | `LISTS_INTERVAL` (`1800`) | Feed/lists refresh, 60 to 86400 s |
| `retention_days` | `RETENTION_DAYS` (`365`) | Local history kept, 1 to 3650 days (10 years) |
| `auto_cleanup` | `AUTO_CLEANUP` (`1`) | Auto-delete older than the retention period; off = keep until purged |
| `shodan_enabled` | `SHODAN_ENABLED` (`0`) | Optional WAN-exposure check: hourly Shodan InternetDB lookup of the router's WAN IP (free, no key) |
| `connection_mode` | `CONNECTION_MODE` (`pull`) | `pull` = ARGUS reads the router over SSH; `push` = a small agent on the router sends new rows to ARGUS (SSH can stay off) |
| `push_url` | `PUSH_URL` (blank) | Address the router's push agent sends to (e.g. `http://192.168.1.10:8099`) |
| `push_token` | `PUSH_TOKEN` (blank) | Generated by ARGUS for push mode; internal secret, never returned by the API |

**Two connection methods**, chosen in the Setup tab:

- **ARGUS pulls from the router (SSH)**, the default: snapshots over SSH every 30 s, including the
  router's Tailscale status and peer traffic counters.
- **Router pushes to ARGUS (no SSH left on)**: the Setup tab's wizard prepares a one-time install
  command (`curl -fsSL <url>/api/push/setup.sh | sh`, valid 15 min; served only while armed from the
  page). Run it once via a temporary SSH session; it installs `/jffs/scripts/skynet-argus-push` +
  cron, sends a first batch and prints ✓. The agent sends only new event rows, trailing hourly rows,
  a router summary every minute, settings/devices/lists when they change, gzipped and authenticated
  with a token ARGUS generated (never displayed), plus (`POST /api/push/tailnet`) the router's
  Tailscale status every minute when Tailscale is installed. SSH can then be disabled; an uninstall
  command removes the agent. Re-run the install command once to update an older agent. Requires
  stock Merlin tools (`sqlite3`, `curl`, `openssl`, `cru`); Tailscale is optional.

**API:** `GET/POST /api/config`, `POST /api/config/test`, `POST /api/config/key`,
`POST /api/maintenance/purge`, `POST /api/push/arm`, `POST /api/shodan/refresh`,
`GET /api/push/setup.sh`, `GET /api/push/uninstall.sh` (while armed), `POST /api/push/ingest`
(token-authenticated gzipped batch), `POST /api/push/tailnet` (token-authenticated Tailscale status JSON). The Setup tab also carries the numbered router-side guide:
Asuswrt-Merlin + Skynet v9 requirements, enabling SSH, authorizing a key, Packet Logging/`history.db`,
Docker compose, an optional reverse proxy, and troubleshooting.

### Ranges and the map

Spans ≤ 7 days inside captured event history are served from `events` (1 h buckets; 6 h buckets for
2 to 7 d); longer/older windows are UTC-day aligned and served from the `days*` rollups. The response
carries `mode`, `span`, `series_granularity`, `hours_from`, `detail_from` and `retention_days` so the
page can show what a window is actually made of.

`world.js` is generated: `WORLD.paths` maps ISO alpha-2 → SVG path in a 1000×500 Web Mercator
viewBox cropped to 60°S to 84°N, and `WORLD.centers` holds approximate centroids for bubble markers.
Shapes come from Natural Earth 110m (plus small islands from 50m); rings crossing the antimeridian
are unwrapped and clipped at ±180. Regenerate with `python3 tools/build_world_map.py world.js`.

### Files

| File | Role |
|---|---|
| `app.py` | collector + HTTP server + range queries + filter/country attribution |
| `store.py` | long-term SQLite store: full-fidelity events mirror, rollups, retention |
| `index.html` | the dashboard page (vanilla JS, no external assets) |
| `world.js` | embedded world map paths + centroids (generated by `tools/build_world_map.py`) |
| `tools/build_world_map.py` | regenerates `world.js` from Natural Earth TopoJSON |
| `tools/tailscale_snapshot.py` | writes the sanitized Tailscale status snapshot ARGUS reads |
| `docker/Dockerfile` | `python:3.12-slim` + `openssh-client`, user `appuser` (uid 1000) |
| `docker/docker-compose.yml` | example production compose stack (build, SSH key mount, port binding) |
| `docker/docker-compose.dev.yml` | example dev stack on port 8198 with `ARGUS_DEBUG=1` and a separate `data-dev/` folder |

### Tailscale
Tailscale support is optional and read-only. If your router runs Tailscale as an exit node (or simply
joins your tailnet), [TAILMON](https://github.com/ViktorJp/TAILMON) is a community script that installs,
configures and monitors Tailscale on Asuswrt-Merlin routers; ARGUS does not require it. ARGUS reads the router's
own `tailscale status --json` over SSH every 60 s: that is the primary Tailnet presence view and the
**Collector node** card shows the router. For routers without Tailscale (or push mode), use the
fallback snapshot feed below. In both cases node public keys, user IDs and email addresses are
dropped, leaving hostnames, tailnet IPs, OS, online/last-seen, tags, routes and relay.

- **Router Tailscale (primary):** no feed setup needed. In SSH pull mode ARGUS reads the router's
  client over SSH every 60 s; in push mode the router push agent sends the same `tailscale status
  --json` every minute through the existing authenticated feed. Both modes use it for device
  presence and router-side traffic counters.
- **Snapshot file (fallback for routers without Tailscale, or for another node's view):**
  `python3 tools/tailscale_snapshot.py --container tailscale --out /srv/argus/data/tailscale_status.json`
  run from a timer every minute (the example `docker exec` can be replaced by a plain
  `tailscale status --json` when Tailscale runs on the host).
- **LocalAPI socket (host Tailscale):** mount
  `/var/run/tailscale/tailscaled.sock:/tailscale/tailscaled.sock:ro`; ARGUS queries it directly when
  `TAILSCALE_SOCKET` exists.
- `TAILSCALE_STATUS_FILE` defaults to `/data/tailscale_status.json`.
- **Tailnet-only guard:** set `ARGUS_TAILNET_ONLY=1` to allow only Tailscale addresses plus
  loopback. Override with `ARGUS_TAILNET_ALLOW=100.64.0.0/10,127.0.0.0/8` (comma-separated CIDRs).
  `ARGUS_TRUSTED_PROXIES` defaults to loopback + `172.16.0.0/12` for reading `X-Forwarded-For`.
  `/healthz` stays open for monitors. The Setup tab shows the current guard state and copyable
  `tailscale serve` / compose snippets.
- **Viewer identity:** behind `tailscale serve` on the same host, ARGUS shows the `Tailscale-User-Login`
  / `Tailscale-User-Name` header (only trusted from loopback). Otherwise a tailnet client IP is
  matched to the device name in the snapshot.
- 100.x and Tailscale IPv6 addresses in Investigate or Clients resolve to the snapshot device name.
- **Router-side traffic stats:** in SSH pull mode ARGUS reads the router's own
  `tailscale status --json` every 60 s (`TAILNET_TRAFFIC_INTERVAL`, 30 to 3600 s); in push mode the
  router push agent sends it every minute via `POST /api/push/tailnet`. ARGUS stores per-peer
  deltas in `tailnet_traffic` (60 s samples, kept 30 days) plus hourly sums in `tailnet_hours`
  (kept for `retention_days`). The Tailnet tab shows cumulative from/to-tailnet bytes, current
  rates, active peers and a traffic chart for the selected range. Counters are the router's view:
  this covers tailnet traffic routed through the router as subnet router or exit node, not direct
  peer-to-peer traffic elsewhere. The snapshot file and LocalAPI socket fallback give device
  presence only, not router-side traffic.

### Development and debugging

Set `ARGUS_DEBUG=1` in the container environment to turn on debug mode: the app logs full
tracebacks to the container log (for example `docker logs argus-dev`) and API error responses
include the traceback instead of a short message. Leave it unset in production. Config values and
router credentials are never included in the responses.

For a safe dev copy, `docker/docker-compose.dev.yml` runs the same image on port 8198 with its own
`data-dev/` folder and debug mode on. Seed it with a copy of `skynet.db` (use SQLite's `.backup`,
not a live file copy) and `config.json` if you want real data to test against; otherwise it starts
empty. Changes can be tested there before rebuilding the production stack.

### Raspberry Pi or another Linux server

On a Raspberry Pi running Raspberry Pi OS, or another Linux server running Debian or Ubuntu with `systemd`:

```sh
curl -fsSL https://raw.githubusercontent.com/theorangedynamo/argus/main/install.sh | sudo bash
```

The installer installs missing Python and OpenSSH dependencies, downloads the latest release to `/opt/argus`, creates the `argus` user and `/var/lib/argus`, generates `/etc/argus/argus_key`, installs a systemd service and prints the router public key to authorize. It runs on Debian, Ubuntu and Raspberry Pi OS; for a Raspberry Pi, use a Pi 4 or 5 with 4 GB+ RAM, 64-bit Raspberry Pi OS Bookworm, wired Ethernet, and an SSD or USB 3 drive for `/var/lib/argus` (Pi 3 works for smaller histories; Pi Zero is not recommended for long-term retention). See the [setup page](https://argus.labsmith.dev/setup.html) for the full bare-metal and Docker walkthrough, including a sample Compose file.

### Docker deploy

Any Linux host with Docker and network access to the router. From the source folder:

```sh
docker compose -f docker/docker-compose.yml up -d --build
```

Run that from the repo root. `data/` is runtime state, git-ignored: `skynet.db` (the only irreplaceable file: the long-term
event store, plus its WAL files while running), plus disposable snapshot/lists/country-zones/cache
files. Put a reverse proxy in front if you want a hostname and TLS; ARGUS has no login, so keep it on
your LAN or tailnet (`docker/docker-compose.yml` publishes `8099:8099`, adjust to bind an IP). To back up
while running, copy the whole `data/` directory or use SQLite's `.backup`; never copy just
`skynet.db` on its own.

## Credits & acknowledgements

The firmware, firewall and protection engines are built and maintained by other people:

- **Asuswrt-Merlin**: third-party ASUS router firmware by **Eric Sauvageau (RMerlin)** and its
  contributors. <https://www.asuswrt-merlin.net/> (independent of ASUS).
- **Skynet**: the IPSet/iptables-based IPv4 firewall add-on for Asuswrt-Merlin by **Adamm00
  (Adam)**: feeds, country blocks, manual rules, IoT isolation and the `history.db` history ARGUS
  reads. <https://github.com/Adamm00/IPSet_ASUS>. ARGUS is independent and not affiliated with or
  endorsed by the Skynet project.
- **Trend Micro AiProtection** and the ASUS **Traffic Analyzer**: router-side protection and DPI;
  ARGUS only displays their local events and rollups read-only.
- **TAILMON**: a community script by **Viktor Jaep (ViktorJp)** that installs, configures and
  monitors Tailscale on Asuswrt-Merlin routers, including exit-node and subnet-route setups.
  <https://github.com/ViktorJp/TAILMON>. ARGUS is independent and not affiliated with or endorsed by
  TAILMON or Tailscale.
- **ipdeny**: free IP-to-country zone data. <https://www.ipdeny.com/>
- Built with Python's standard library and SQLite; no external scripts, fonts or trackers.

All credit for firmware, firewall enforcement and protection belongs to their authors and
maintainers.

**ARGUS**: created and maintained by [theorangedynamo](https://github.com/theorangedynamo).

If you find ARGUS useful, consider supporting the project: [paypal.me/theorangedynamo](https://paypal.me/theorangedynamo).

## Contributing

Bug reports and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and use the GitHub issue templates. Report security issues privately as described in [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
