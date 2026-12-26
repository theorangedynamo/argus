# ARGUS setup and configuration

This guide covers installing ARGUS on Linux, a Raspberry Pi or Docker, configuring every built-in feature, running it on your own host, and keeping it healthy. For the one-line bare-metal installer, see the [setup page](https://argus.labsmith.dev/setup). For a short first run, start with [Getting started](getting-started.md). For browser help, see [Web UI](webui.md). For problems, see [Troubleshooting](troubleshooting.md).

## 1. Requirements

| Part | Requirement |
|---|---|
| Router | Supported ASUS router running Asuswrt-Merlin. Full list: [README → Supported routers](../README.md#supported-routers). |
| Firewall data | Skynet v9 installed with Packet Logging enabled (`history.db`). Skynet needs IPSet 6 or 7, SSH access and a writable USB partition. |
| ARGUS host | Linux host, VM, NAS or Raspberry Pi with Python 3.10+ and `openssh-client` (bare metal), or Docker Engine and Docker Compose v2. Port 8099 is published by default. |
| Network | The ARGUS host can reach the router over SSH (pull mode) or the router can reach the ARGUS host over HTTP (push mode). Your browser can reach the ARGUS port. |
| Security | ARGUS has an optional admin login (off by default; Setup → Access control). Expose it only on your LAN or a private Tailscale tailnet, or put HTTPS in front if login is enabled. |

ARGUS is read-only. It never writes to the router, changes Skynet rules, or edits router settings.

## 2. Router preparation

### Enable SSH

Router WebUI → **Administration → System**:

- **Enable SSH**: **LAN only** (do not use LAN + WAN).
- **SSH Port**: 22 unless you changed it.
- Note the router login name (often `admin`).

### Authorize a key for ARGUS

Generate a dedicated key on the Docker host:

```sh
mkdir -p /srv/argus/ssh
cd /srv/argus/ssh
ssh-keygen -t ed25519 -f argus_key -N ""
cat argus_key.pub
```

Paste the one-line public key into **Router WebUI → Administration → System → SSH Authentication Key**, then apply. Keep `argus_key` private and readable only by the container user. ARGUS never displays the key or its path in the UI.

Test from the Docker host:

```sh
ssh -i /srv/argus/ssh/argus_key admin@192.168.1.1 \
  "nvram get productid; grep -o 'skynetloc=[^ ]*' /jffs/scripts/firewall-start"
```

### Enable Skynet block history

Skynet v9 writes `history.db` only when Packet Logging is on:

Router WebUI → Skynet → **Statistics → Packet Logging**, or over SSH:

```sh
sh /jffs/scripts/firewall settings logmode enable
sh /jffs/scripts/firewall collect
```

The Skynet folder usually lives on the USB drive under `/tmp/mnt/<label>/skynet`. It must contain `history.db`, `webui/settings.js` and `lists/`. ARGUS finds it from the `skynetloc=` line in `/jffs/scripts/firewall-start` or from `/tmp/mnt/*/skynet/history.db`.

### Optional: Tailscale on the router

ARGUS reads the router's Tailscale client when it is installed. TAILMON is a community script that installs, configures and monitors Tailscale on Asuswrt-Merlin routers, including exit-node and subnet-route setups: <https://github.com/ViktorJp/TAILMON>. ARGUS does not require TAILMON.

## 3. Install ARGUS

### One-line installer (Raspberry Pi or another Linux server)

On a Raspberry Pi running Raspberry Pi OS, or another Linux server running Debian or Ubuntu with `systemd`:

```sh
curl -fsSL https://raw.githubusercontent.com/theorangedynamo/argus/main/install.sh | sudo bash
```

The installer creates the `argus` user, installs to `/opt/argus`, keeps data in `/var/lib/argus`, creates `/etc/argus/argus_key`, installs a systemd unit and prints the router public key. It is safe to re-run; existing data and config are kept. It runs on Debian, Ubuntu and Raspberry Pi OS. Best Raspberry Pi configuration: Pi 4 or 5 with 4 GB+ RAM, 64-bit Raspberry Pi OS Bookworm, wired Ethernet and an SSD or USB 3 drive for `/var/lib/argus`; a Pi 3 works for smaller histories and a Pi Zero is not recommended for long-term retention.

**Already running a Raspberry Pi?** ARGUS can live happily alongside projects like Pi-hole on the same device with a minimal install footprint: it adds only a small Python service, its own user and a local SQLite database, and does not change Pi-hole or DNS settings. Check storage first: firewall history is stored locally, and long retention needs an SSD or USB drive with enough free space. Pi 4 or 5 with 4 GB+ RAM and 64-bit Raspberry Pi OS is recommended; a Pi 3 works for smaller histories.

### Updating ARGUS

ARGUS shows its current version in the dashboard header and checks the latest GitHub release every 6 hours. When a newer release exists, a yellow exclamation appears next to the version. Click it to open the **Setup** tab at **Updating? Run this.**

**One-line installer (Raspberry Pi or Linux):** re-run the installer. It keeps your data, config and SSH key:

```sh
curl -fsSL https://raw.githubusercontent.com/theorangedynamo/argus/main/install.sh | sudo bash
```

**Docker Compose:** pull the latest source and rebuild:

```sh
cd /srv/argus
sudo git pull
sudo docker compose -f docker/docker-compose.yml up -d --build
```

### Docker compose guide

### Folder layout

A working stack folder looks like this:

```text
/srv/argus/
├── app.py
├── store.py
├── index.html
├── world.js
├── docker/
│   ├── Dockerfile
│   ├── docker-compose.yml
│   └── docker-compose.dev.yml
├── data/              # runtime state, created on first start; back this up
└── ssh/
    └── argus_key      # private key, chmod 600, never commit
```

`data/` is runtime state and is git-ignored. It contains `skynet.db` (the long-term SQLite store), `config.json` (settings saved from the Setup tab), `notify.json` (notification channels/rules, mode `600`), optional `auth.json` (admin login hash and session secret, mode `600`), status/cache files and router snapshots.

### Production compose example

The repository's `docker/docker-compose.yml` is a generic example. Keep it in `docker/` and adjust the host-specific parts:

```yaml
name: argus

services:
  argus:
    build:
      context: ..
      dockerfile: docker/Dockerfile
    container_name: argus
    restart: unless-stopped
    user: "1000:1000"
    environment:
      HOME: /data
      TZ: UTC
      PORT: "8099"
      PULL_INTERVAL: "30"
      RETENTION_DAYS: "365"
    volumes:
      - ../data:/data
      - ../ssh:/ssh:ro
    ports:
      - "192.168.1.10:8099:8099"
    mem_limit: 192m
    logging:
      driver: json-file
      options: { max-size: 10m, max-file: "3" }
```

- `build` uses the repo root as context and `docker/Dockerfile` (`python:3.12-slim` plus `openssh-client`, runs as UID 1000 `appuser`).
- `user: "1000:1000"` matches the `data/` folder owner and SSH key owner on the host.
- `../data:/data` stores the database and runtime files at the repo root. Back up this folder; it is the only state you cannot rebuild.
- `../ssh:/ssh:ro` makes the private key available inside the container at `/ssh/argus_key`. Mount only the key file or the SSH folder read-only.
- `ports`: bind to the Docker host's LAN IP so ARGUS is not exposed on unwanted interfaces. Change the left side to the port you want on the host.
- `mem_limit: 192m` is enough for typical home use; raise it if you keep very large histories.
- No separate database container or external database is required.

Start it:

```sh
cd /srv/argus
sudo docker compose -f docker/docker-compose.yml up -d --build
sudo docker compose -f docker/docker-compose.yml logs -f argus
curl http://192.168.1.10:8099/healthz
```

The health endpoint returns `ok`. Open `http://192.168.1.10:8099/` in a browser.

### Alternative: `docker run`

If you do not want compose, build the image and run the container directly:

```sh
cd /srv/argus
sudo docker build -f docker/Dockerfile -t argus .
sudo docker run -d \
  --name argus \
  --restart unless-stopped \
  --user 1000:1000 \
  -e HOME=/data -e TZ=UTC -e PORT=8099 \
  -v /srv/argus/data:/data \
  -v /srv/argus/ssh:/ssh:ro \
  -p 192.168.1.10:8099:8099 \
  --memory 192m \
  argus
```

Compose is recommended because upgrades and configuration are easier to keep in one file.

### Permissions

The container runs as UID/GID 1000. Fix ownership if the container logs permission errors or cannot read the key:

```sh
sudo mkdir -p /srv/argus/data
sudo chown -R 1000:1000 /srv/argus/data
sudo chown 1000:1000 /srv/argus/ssh/argus_key
chmod 600 /srv/argus/ssh/argus_key
```

Do not make the private key world-readable. Do not copy the key into `/data` or into git.

## 4. Environment variables

Environment variables supply defaults. Values saved from the **Setup** tab live in `data/config.json` and override the environment defaults without a rebuild. The UI-editable values are marked with a star.

| Variable | Default | What it does |
|---|---|---|
| `TZ` | container default (UTC) | Timezone for container logs and scheduled processes. The UI formats times in your browser's timezone. |
| `PORT` | `8099` | HTTP port inside the container. |
| `DATA` | `/data` | Data directory; mount a persistent volume here. |
| `ROUTER_HOST` ★ | `192.168.1.1` | Router IPv4 address or hostname. |
| `ROUTER_SSH_PORT` ★ | `22` | Router SSH port. |
| `ROUTER_USER` ★ | `admin` | Router SSH login. |
| `SSH_KEY` ★ | `/ssh/argus_key` | Private key path inside the container. |
| `SKYNET_DIR` ★ | blank | Skynet folder on the router. Blank = auto-detect. |
| `PULL_INTERVAL` ★ | `30` | Pull snapshot interval in seconds, 5 to 3600. |
| `LISTS_INTERVAL` ★ | `1800` | Feed/country/rules refresh interval, 60 to 86400 s. |
| `RETENTION_DAYS` ★ | `365` | Local history kept, 1 to 3650 days. |
| `AUTO_CLEANUP` ★ | `1` (on) | Delete data older than retention automatically; off = keep until purged. |
| `CONNECTION_MODE` ★ | `pull` | `pull` = ARGUS reads over SSH; `push` = router agent sends data. |
| `SHODAN_ENABLED` ★ | `0` (off) | Optional WAN exposure lookup against Shodan InternetDB. |
| `UPDATE_CHECK` ★ | `1` (on) | Check Skynet's GitHub script every 6 hours for a newer version. |
| `PUSH_URL` ★ | blank | Address the router agent sends to. |
| `PUSH_TOKEN` | blank | Generated when you arm a push install. Never returned by the API. |
| `TAILSCALE_STATUS_FILE` | `/data/tailscale_status.json` | Snapshot file read by `tools/tailscale_snapshot.py` when router Tailscale data is absent. |
| `TAILSCALE_SOCKET` | `/tailscale/tailscaled.sock` | Mounted Tailscale LocalAPI socket. |
| `TAILNET_TRAFFIC_INTERVAL` | `60` | Router-side tailnet sampling interval in pull mode, 30 to 3600 s. |
| `ARGUS_TAILNET_ONLY` | off | `1` = only allow Loopback and Tailscale addresses. |
| `ARGUS_TAILNET_ALLOW` | `100.64.0.0/10,127.0.0.0/8,::1/128` | Comma-separated CIDRs accepted by the tailnet guard. |
| `ARGUS_TRUSTED_PROXIES` | `127.0.0.0/8,::1/128,172.16.0.0/12` | Proxies whose `X-Forwarded-For` header is trusted. |
| `ARGUS_ALLOWED_HOSTS` | blank | Extra hostnames accepted in the `Host` header (comma separated). IP literals, `localhost`, dotless LAN names, `*.ts.net`, `*.local`, `*.lan` and `*.home.arpa` are allowed by default. |
| `ARGUS_PUBLIC_URL` | blank | Absolute base URL used in AI agent webhook payloads (`dashboard_url`, `mcp_endpoint`), e.g. `https://argus.example.com`. Relative links are sent when blank. |
| `ARGUS_DEMO` | off | `1` = public synthetic demo mode: regenerate demo data on start, reject all POSTs, show the DEMO banner and disable Setup/Notify controls. |
| `ARGUS_DEBUG` | off | `1` = full tracebacks in logs and API error responses. Do not leave on in production. |
| `COUNTRY_DB_INTERVAL` | `604800` (7 days) | ipdeny country-zone refresh interval. |
| `SHODAN_INTERVAL` | `3600` | Minimum seconds between Shodan checks. |
| `SKYNET_UPDATE_INTERVAL` | `21600` (6 hours) | Skynet update check interval. |
| `TAILMON_UPDATE_INTERVAL` | `21600` (6 hours) | TAILMON update check interval. |
| `MERLIN_UPDATE_INTERVAL` | `21600` (6 hours) | Asuswrt-Merlin stable firmware update check interval. |


## 5. Setup tab settings

Open **Setup** in the dashboard. Status cards at the top show the active connection, router model/firmware, Skynet folder, router history state, and either the SSH key status (pull) or the push agent status (push).

### History and data controls

- **History retention (days)**: 1 to 3650, default 365. Applies to detailed events and hourly/daily rollups.
- **Automatic cleanup**: when checked, the collector prunes data older than retention each day. Unchecked keeps everything until you purge.
- **Storage & cleanup**: shows database size and WAL, stored events, oldest/newest data and auto-cleanup state. **Automatic cleanup** can be enabled/disabled and set to delete records older than 30, 90, 180, 365, 730, 1825 or a custom number of days (default 365 = 1 year; runs once a day). **Purge old data** deletes rows older than the same options immediately, compacts the database and reports freed space.
- **WAN exposure (Shodan)**: optional. When on, ARGUS asks Shodan's free InternetDB about the router's public WAN IP about once an hour (or when it changes) and shows open ports, hostnames and CVEs on Overview. Off by default.
- **Skynet, TAILMON & Merlin updates**: when on, ARGUS reads Skynet's `firewall.sh` version header and TAILMON's `version.txt` on GitHub, plus Asuswrt-Merlin's **Latest release** stable list for the router model, every 6 hours. The **Update** tab shows current and latest versions for ARGUS, Skynet, TAILMON and Asuswrt-Merlin stable firmware, an amber dot when any is behind, and links to each project's release, project or changelog page. ARGUS does not install updates.

### DNS filtering (AdGuard Home and Pi-hole v6; Diversion coming soon)

Open **Setup → DNS filtering** to connect a DNS filter read-only. ARGUS supports **AdGuard Home** and **Pi-hole v6**; Diversion is listed as coming soon and will use the same normalized DNS data.

- **Provider**: AdGuard Home or Pi-hole (v6).
- **AdGuard Home URL**: base URL of the admin interface (commonly port 3001).
- **Pi-hole URL**: base URL of the Pi-hole v6 web interface (for example `http://192.168.1.20:8080`; no `/admin` needed).
- **Username / Password**: AdGuard uses username and password; Pi-hole uses the web/API password only. The password is write-only and stored in `data/dns.json` (mode `600`); leave it blank to keep the saved value.
- **Poll interval**: 15–3600 seconds, default 60.
- **Raw query retention**: 1–3650 days, default 90.
- **Store allowed queries**: off by default; blocked (and AdGuard rewrite) events are stored, while the DNS source's stats provide total and top-queried figures.
- **Test connection** checks the provider's status, version and stats endpoints without changing anything.

ARGUS reads Pi-hole v6 through `/api/auth` (session SID) and read-only `/api/stats/*`, `/api/queries` and `/api/lists` endpoints. It never changes Pi-hole settings, blocklists or blocking state. For AdGuard, connect to the primary instance, not the synced replica, because the replica does not receive query logs or statistics. DNS query logs contain browsing history; keep the dashboard on a trusted LAN or private tailnet.

Only one DNS source can be enabled at a time. When the source is enabled and configured, it also appears on the **Update** tab with its current and latest versions; DNS products that are not integrated or not enabled are not shown there.

### MCP server (AI access)

Open **Setup → MCP server — AI access** to let an AI agent query ARGUS over MCP (Streamable HTTP, JSON-RPC at `/mcp`). It is off by default and requires a bearer token on every request.

- **Create token**: give it a label and scope. **Read-only** exposes status, overview, investigate, events, DNS, clients, alerts, update status and investigation notes. **Read + act** also allows acknowledging/tagging alerts, saving/deleting investigation notes and deleting notes.
- Tokens are shown once, stored only as SHA-256 hashes, and can be revoked individually. The endpoint and recent MCP calls (token label, method/tool, duration, error) appear in the same panel.
- Clients send `Authorization: Bearer <token>`. Missing or invalid tokens get `401`; disabled MCP gets `404`; calls are rate-limited.
- Write tools only touch ARGUS-local alert acknowledgements/tags and investigation notes; ARGUS remains read-only on the router and never changes Skynet rules or firewall settings.
- MCP configuration is stored in `data/mcp.json` (mode `600`); tokens, audit rows, alert acks/tags and notes live in `data/skynet.db`.
- Keep ARGUS on a trusted LAN or private tailnet. Do not expose `/mcp` publicly.

To trigger an AI investigation from an alert, enable the **AI agent webhook** channel in Notify and select it on the alert rule. ARGUS POSTs a signed JSON payload with `alert_id`, `rule_id`, severity, title, message, `data`, `dashboard_url` and `mcp_endpoint`; the receiver verifies `X-Argus-Signature` (`sha256=HMAC(secret, timestamp + "." + body)`) and `X-Argus-Timestamp` before calling MCP. Never put the MCP token in the webhook payload. Set `ARGUS_PUBLIC_URL` if the receiver needs absolute URLs.

### Access control (optional login)

ARGUS has no login by default. To require a login, open **Setup → Access control**, fill in the admin username and password twice, and click **Enable login**. Passwords are stored as a salted scrypt hash in `data/auth.json` (mode `600`) and are never shown again.

- Minimum password strength is **Good**: 12 or more characters with at least three of lowercase, uppercase, numbers and punctuation. The form shows Very weak, Weak, Good or Strong as you type; Weak is not accepted.
- Enter the password twice to enable.
- When enabled, `/` redirects to `/login`, API calls require a signed session cookie (7 days), and Setup shows **Change password** and **Turn off login**.
- Changing the password signs out existing sessions. Turning off login clears the saved credentials.
- Demo mode ignores login and stays read-only.
- Forgot the password? Stop ARGUS, delete `data/auth.json` on the host, and start it again. Login returns to off so you can create a new admin.

The Setup tab's **Router setup** panel walks through the same one-time router steps as this guide. The **Troubleshooting** section below in this document covers common failure messages.

## 6. Pull mode (router → ARGUS over SSH)

Pull mode is the default. ARGUS connects to the router over SSH every `pull_interval` seconds (default 30):

1. It takes a consistent snapshot of Skynet's `history.db` (using SQLite's backup mechanism over SSH).
2. It mirrors Skynet's events and hourly totals into `/data/skynet.db`, builds daily rollups, and prunes data past retention.
3. It reads DHCP leases, the custom client list, `webui/settings.js`, Skynet's lists/country zones, router `nvram`/WAN/uptime and router extras:
   - AiProtection events and security posture
   - Traffic Analyzer (DPI) app/category/device totals
   - Router clients and Wi-Fi information
   - Router syslog events
4. It reads the router's Tailscale status (`tailscale status --json`) every 60 seconds for Tailnet devices and router-side traffic counters when Tailscale is present.
5. Every `lists_interval` seconds (default 30 minutes) it reloads Skynet's lists and country zones and refreshes feed/rule health.

Chosen in Setup under **Configuration → ARGUS pulls from the router (SSH)**. Fill in:

| Field | Notes |
|---|---|
| Router address | LAN IP or hostname, e.g. `192.168.1.1`. |
| SSH port | Usually 22. |
| SSH user | Router login name. |
| SSH private key path | Path inside the container, e.g. `/ssh/argus_key`. Leave blank to keep the current key. |
| Skynet folder | Optional. Leave blank to auto-detect. |
| Snapshot interval | Seconds between history scans. |
| Lists refresh interval | Seconds between feed/country refreshes. |

Click **Test connection** to check SSH, router model/firmware, Skynet folder and required files. Click **Save & apply**. The collector wakes immediately and reconnects.

If you prefer installing the key from the browser, expand **Install a private key by pasting it**. The text box is write-only; if login is still off, anyone on the network can reach it, so enable Access control or use it only on a trusted network.

## 7. Push mode (router → ARGUS)

Push mode runs a small agent on the router. It needs no open SSH port after the one-time install and sends new data every minute.

Chosen in Setup under **Configuration → Router pushes to ARGUS (no SSH left on)**.

### What the agent sends

Every minute the agent sends only new Skynet rows:

- new `history.db` events and trailing hourly totals, gzipped;
- a router summary (`Skynet folder`, version, WAN/LAN nvram, uptime, default routes);
- DHCP leases, custom client list and `settings.js` when their hash changes;
- Skynet lists/country/rule files every 30 minutes when changed;
- **Tailscale status** (`tailscale status --json`) every minute when Tailscale is installed at `/opt/bin/tailscale` or available as `tailscale` in `PATH`.

The payload is authenticated with the `X-Argus-Token` header. The token is generated by ARGUS when you prepare the installer and is never displayed in the UI or returned by the API.

### Install push mode

1. In Setup select **Router pushes to ARGUS** and save.
2. Enter **Address the router will push to**, usually `http://<docker-host-lan-ip>:8099`. The router must be able to reach it.
3. Click **Prepare install command**. A single `curl -fsSL "<url>/api/push/setup.sh" | sh` command is shown, valid for 15 minutes.
4. Enable SSH temporarily on the router (LAN only), open a terminal on your computer, connect with `ssh admin@192.168.1.1`, and paste that command.
5. The installer checks for `sqlite3`, `curl`, `openssl` and JFFS scripts, locates the Skynet folder, writes:
   - `/jffs/configs/argus_push.conf` (URL + token, mode 0600);
   - `/jffs/scripts/skynet-argus-push`;
   - cron entry `ARGUS_PUSH` running every minute.
   It also adds an idempotent `ARGUS_PUSH` line to `/jffs/scripts/services-start`, sends the first batch, and runs the first Tailscale send if Tailscale is present.
6. When it prints `✓ Connected to ARGUS`, disable SSH again: Router WebUI → **Administration → System** → **Enable SSH** = **No** → Apply.

The Setup page shows **Agent status** (connected / stale / waiting / not installed), **Last push**, and **Rows in last push**.

### Updating an existing push agent

If you installed the agent before the Tailnet feed was added, press **Prepare install command** and run the new command once on the router. It replaces the script and config, keeps `/jffs` state and your existing history, and starts sending Tailscale data too. This is safe to run again at any time.

### Persistence and uninstall

- The agent and the services-start hook live in `/jffs`; they survive normal Asuswrt-Merlin firmware updates and Tailscale/TAILMON updates. A factory reset, **Format JFFS partition at next boot**, or NVRAM reset wipes them: re-run the install command.
- Tailscale/Entware and its config live on the USB `/opt` partition and survive ordinary firmware updates; reformatting the USB or removing Entware breaks both Tailscale and the tailnet feed.
- To remove the agent, click **Prepare uninstall command**, enable SSH briefly, and paste the command on the router. It removes the script, cron entry, services-start line and config; then switch ARGUS back to pull mode.

### Push mode limitations

- Tailnet traffic shows data when the agent on the router is updated and Tailscale is running. If Tailscale is absent on the router, the Tailnet tab can still use the snapshot file or LocalAPI socket fallback.
- Router extras that normally use SSH (AiProtection, Traffic Analyzer, clients, syslog) depend on router files; with SSH fully off and no agent support for a given extra, those tabs can show less data or a clear explanation rather than failing.
- Push mode requires the router to reach ARGUS. If you use an HTTPS hostname, the router may not trust the certificate; use the plain `http://<host>:8099` address.

## 8. Tailscale and the Tailnet tab

Tailscale support is optional and read-only. Node public keys, user IDs and email addresses are dropped before storing.

### Router Tailscale in pull mode

If Tailscale is running on the router, nothing else is needed. ARGUS reads `tailscale status --json` over the existing SSH pull every 60 seconds (`TAILNET_TRAFFIC_INTERVAL`) for:

- Tailnet devices, online/offline status, OS, tailnet IPs, tags, routes and exit-node flags;
- router-side peer traffic totals, current rates, active peers and hourly traffic history.

The router is shown as the **Collector node**.

### Router Tailscale in push mode

The push agent sends `tailscale status --json` every minute to `/api/push/tailnet` using the same token. The ARGUS collector stores it with source `router-push` and applies the same delta/hourly rollup code. No extra cron, token or SSH is needed.

If an older push agent is installed, re-run the install command once. The Setup page's push panel and Tailscale access panel include the same instructions.

### Snapshot file fallback

For routers without Tailscale, another node's view, or snapshot-style setups:

```sh
python3 tools/tailscale_snapshot.py --out /srv/argus/data/tailscale_status.json
```

Run it from a timer every minute on a host that can run `tailscale status` (or with `--container <tailscale-container>`). The script drops private fields and writes the sanitized snapshot. `TAILSCALE_STATUS_FILE` defaults to `/data/tailscale_status.json`.

### LocalAPI socket fallback

If Tailscale runs on the same host as ARGUS, mount the socket read-only:

```yaml
volumes:
  - /var/run/tailscale/tailscaled.sock:/tailscale/tailscaled.sock:ro
```

ARGUS reads it when `TAILSCALE_SOCKET` exists (default `/tailscale/tailscaled.sock`). The socket and snapshot give device presence, not router-side traffic counters.

### Tailnet-only guard

Set `ARGUS_TAILNET_ONLY=1` to allow only Tailscale addresses plus loopback. Override accepted ranges with `ARGUS_TAILNET_ALLOW` (default `100.64.0.0/10,127.0.0.0/8,::1/128`). `ARGUS_TRUSTED_PROXIES` defaults to loopback and `172.16.0.0/12` for reading forwarded headers. `/healthz` stays open for monitors.

Behind `tailscale serve`, ARGUS shows the viewer name from `Tailscale-User-Login` / `Tailscale-User-Name`; those headers are trusted only from loopback. Setup includes copyable examples:

```sh
tailscale serve --bg --https=443 http://127.0.0.1:8099
```

and the guard environment values.

## 9. Alerts and notifications

ARGUS can send push or email notifications when selected events happen. Open the **Notify** tab to configure alerts and notifications. (The channels, rules, quiet hours and digest are no longer on the Setup tab.) Notification configuration lives in `data/notify.json` (mode 0600); alert state and the notification log are tables in `data/skynet.db`. Secrets are write-only: the API and page never return a saved token or password, and an input left blank keeps the saved value.

When login is off, anyone who can open ARGUS can change notification settings. Enable **Setup → Access control** or keep ARGUS on a trusted LAN or tailnet.

### Channels

| Channel | What you need | Notes |
|---|---|---|
| **Pushover** | API token and user key | Native mobile push. Critical alerts use high priority. |
| **ntfy** | Server URL (default `https://ntfy.sh`) and topic; optional access token | Works with ntfy.sh or a self-hosted ntfy server. |
| **Webhook** | URL; optional shared secret | POSTs JSON `{source, event, severity, title, message, data, timestamp}`. The secret is sent as `X-Argus-Secret`. Works with Home Assistant, n8n, Node-RED, Slack/Discord relays and custom scripts. |
| **AI agent webhook** | Receiver URL and HMAC signing secret | POSTs signed JSON `{source, alert_id, rule_id, severity, title, message, data, occurred_at, dashboard_url, mcp_endpoint}` with `X-Argus-Signature` and `X-Argus-Timestamp`. Designed for an AI agent that investigates through ARGUS MCP. |
| **Email (SMTP)** | Host, port, TLS mode (`starttls`, `ssl`, `none`), from and to addresses; optional username/password | Plain-text email. Default minimum severity is `info`, which makes it a good digest/fallback channel. |
| **Telegram** | Bot token and chat ID | Sends through the Telegram Bot API. |

Each channel has **Enabled**, **Minimum severity** (`info`, `warning`, `critical`) and a **Test** button. Test uses the current form values and logs the result in Recent notifications. Channels with minimum severity `warning` skip `info` events; critical events still go through unless quiet hours allow them.

### Alert rules

All rules are off by default. Enable a rule only after you have configured and tested at least one channel. Enabled rules are evaluated after each collector cycle in both pull and push modes. Each rule has a severity, cooldown (minutes), optional thresholds, and optional channel list. Leaving the channel list empty sends the alert through every enabled channel that meets its minimum severity.

| Rule | Default thresholds | What it watches |
|---|---|---|
| Collector cannot reach the router | 10 minutes without a successful SSH sync | Pull mode connection failure |
| Push agent stale | 10 minutes without a push | Push mode agent stopped or unreachable |
| Outbound block from a LAN device | 15 minutes, 1+ hit | Skynet kind 2 blocks, grouped by LAN source |
| Port scan detected | 10 minutes, 50+ distinct destination ports | Inbound source hitting many ports |
| Inbound attack spike | 10 minutes, 500+ inbound hits | Aggregate inbound block burst |
| New client joined the network | 15 minutes | Router clients with `seed=0` first seen in the window |
| AiProtection event | 10 minutes | AiProtection events grouped by type/target/MAC |
| Tailscale node went offline | none | A previously online tailnet device is now offline |
| WAN exposure changed | none | New Shodan InternetDB ports or CVEs (requires WAN exposure enabled) |
| Skynet update available | once per version | Existing six-hourly Skynet version check |
| Software updates available | once per set of versions | Any configured product reports a newer version: ARGUS, Skynet, TAILMON, Asuswrt-Merlin stable or the enabled DNS source |
| Skynet feed unhealthy | none | Feeds or country zones in `failed` or `cached` state |
| Router login failures | 10 minutes, 5+ failures | Auth failures in router syslog |
| Router configuration change | 5 minutes | System syslog entries for upgrade, reboot, `rc_service` or restart |

Cooldowns and entity keys stop repeat alerts. For example, port scans dedupe per source, new clients per MAC, and Skynet updates per version. A failed delivery is recorded in the log; the rule tries again on its next occurrence after cooldown.

### Quiet hours and digests

- **Quiet hours**: suppresses `info` and `warning` alerts during the start/end window using the container timezone (`TZ`). `critical` alerts always send. Suppressed deliveries are logged as `suppressed`.
- **Digest**: optional daily or weekly summary at a chosen time and weekday (container timezone). It covers total events by kind, outbound blocks, new clients, AiProtection events, feed/country health, top inbound sources and any Skynet update. Leave digest channels unchecked to use all enabled channels. Digests bypass quiet hours and minimum-severity filters.
- **Recent notifications**: the Notify tab shows the latest 80 deliveries and failures. The database keeps 90 days of alert log rows.

### API

- `GET /api/alerts` — public notification config (secrets masked), rule/channel definitions and recent log.
- `POST /api/alerts` — save config; send `{"config": {...}}` with channel/rule/quiet/digest values. Blank secret fields keep the saved secret.
- `POST /api/alerts/test` — `{"channel": "webhook", "channel_config": {...}}` sends a test using the draft channel values (blank secrets fall back to saved values).

### Example: Pushover + daily email digest

1. Open the **Notify** tab and find the **Channels** cards.
2. Enter the Pushover API token and user key, tick **Enabled**, choose minimum severity **warning**, click **Test**, then **Save notification settings**.
3. Fill the Email (SMTP) channel and **Test** it; keep minimum severity **info** so digests can use it.
4. Under **Digest**, tick **Send a summary digest**, choose **Daily**, set a time such as `08:00`, tick Email, and save.
5. Optionally set quiet hours for Pushover; critical alerts still send.

## 10. Reverse proxy and HTTPS

ARGUS has no sign-in. If you put a reverse proxy in front, keep it LAN-only or tailnet-only.

ARGUS does not require TLS: it works directly over `http://<lan-ip>:8099` or behind a plain HTTP reverse proxy, and does not send HSTS or redirect to HTTPS. The same-origin API check accepts both `http` and `https`; a plain HTTP proxy that rewrites `Host` to its loopback/private upstream address still works when the browser's `Origin` names an allowed ARGUS host. HTTPS is optional (use a reverse proxy or Tailscale Serve when you want it).

Example Caddy site (replace names and certificate paths with your own):

```caddyfile
argus.example.lan {
    reverse_proxy 192.168.1.10:8099
}
```

If you use the push agent with an HTTPS hostname, the router must trust the certificate. A plain `http://<docker-host>:8099` push address is simpler for the router. `tailscale serve` is another way to reach ARGUS from tailnet devices without exposing it to the LAN or WAN.

## 11. Backups, upgrades and moving hosts

### Back up

Stop the container briefly for a simple copy, or use SQLite's online backup while it runs:

```sh
sudo docker compose -f docker/docker-compose.yml stop argus
sudo tar -czf argus-data-$(date +%F).tar.gz -C /srv/argus data ssh
sudo docker compose -f docker/docker-compose.yml start argus
```

`data/skynet.db` is the irreplaceable file. Copy the whole `data/` folder, including WAL files, or use `sqlite3 ... ".backup"`; do not copy only `skynet.db` while the container is running.

### Upgrade

From the source folder:

```sh
cd /srv/argus
git pull
sudo docker compose -f docker/docker-compose.yml up -d --build
```

Run that from the repo root. `data/` and your `docker/docker-compose.yml` are untouched. Check `sudo docker compose -f docker/docker-compose.yml logs --tail 50 argus` and `/healthz`.

### Move to another host

1. Copy the source folder (including `docker/`), `ssh/argus_key` and `data/` to the new host.
2. Fix ownership to UID/GID 1000.
3. Update the compose port bind and any URLs.
4. Start the stack and open Setup; the saved configuration is inside `data/config.json`.
5. If using push mode, update the push address and re-run the install command on the router.

### Development stack

`docker/docker-compose.dev.yml` is an example development stack on port 8198 with its own `data-dev/` folder and `ARGUS_DEBUG=1`. Point it at a copy of the data, never the production data folder, when testing changes:

```sh
sudo docker compose -f docker/docker-compose.dev.yml up -d --build
```

Debug mode logs full tracebacks and returns stack traces in API errors. Leave it off in production.

## 12. Security checklist

- Keep ARGUS on a trusted LAN or tailnet. Login protection is optional (Setup → Access control) and off by default.
- Bind Docker's published port to a specific LAN IP where possible.
- Protect the private SSH key: `chmod 600`, owned by UID 1000, never in git or `/data`.
- Do not expose the router's SSH port or Skynet WebUI to the WAN.
- Use the tailnet-only guard when exposing ARGUS through Tailscale Serve.
- ARGUS rejects foreign `Host` headers (DNS rebinding) and cross-site browser writes (all API POSTs require same-origin `application/json`); it also sends CSP, frame-denial and nosniff headers. If you reach it by a custom hostname, add it to `ARGUS_ALLOWED_HOSTS`.
- Back up `data/` and keep the backup private; it contains local network and block history.
- The only outbound requests are optional: ipdeny country zones, Skynet, TAILMON, Asuswrt-Merlin stable and AdGuard Home update checks, ARGUS release check, Shodan InternetDB when enabled, Tailscale status reads on the router, and notifications through channels you enable. Configure only notification destinations you trust; anyone who can change Notify settings can send alert content there.

## CrowdSec LAPI integration (optional)

ARGUS can display the active decisions from an existing CrowdSec Local API. It reads `GET /v1/decisions` with a bouncer API key and never calls bouncers or changes router/firewall rules.

1. Create a dedicated read-only bouncer key on the CrowdSec host:
   ```sh
   cscli bouncers add argus-readonly
   ```
2. In ARGUS open **Setup → CrowdSec LAPI**, enter the LAPI URL (for example `http://192.168.1.20:8080`) and the bouncer key, then **Test connection** and **Save CrowdSec settings**.
3. The key is write-only in the UI and stored in `data/crowdsec.json` (mode `600`). Leave the key blank later to keep the saved one.

The active decisions appear on the **Protection** tab and in **Investigate**; MCP clients can read them with `argus_crowdsec_summary` and `argus_list_crowdsec_decisions`. Publishing the metrics port (`6060`) lets the **Update** tab show the running CrowdSec version against the latest GitHub release (set **Metrics URL** in Setup → CrowdSec if it is not `http://<lapi-host>:6060/metrics`).

### Pushing repeat inbound alerts to CrowdSec (optional)

ARGUS can push alerts for repeat inbound attackers straight to the CrowdSec LAPI, so CrowdSec's default profile creates a local ban decision — no bridge container, parser or scenario needed. Each 30s cycle ARGUS counts inbound Skynet blocks per source from its event store and posts one alert (`crowdsecurity/argus-inbound-repeat`) per source that reaches the threshold inside the window.

1. Create a dedicated machine login on the CrowdSec host (choose a strong password):
   ```sh
   cscli machines add argus-push --password 'CHOOSE-A-STRONG-PASSWORD'
   ```
2. In ARGUS open **Setup → CrowdSec LAPI**, fill **Machine id** (`argus-push`) and **Machine password**, tick **Push repeat inbound alerts to CrowdSec**, set the threshold (default 30 blocks per 60 s) and cooldown (default 600 s), then **Save CrowdSec settings**.
3. Credentials are write-only and stored in `data/crowdsec.json` (mode `600`). Alerts appear as decisions with origin `crowdsec` in the Protection tab and `cscli decisions list`.

The read-only NDJSON feed (`/api/crowdsec/feed`) remains available for external consumers.
