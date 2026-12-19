# Getting started with ARGUS

ARGUS is a self-hosted dashboard for ASUS routers running **Asuswrt-Merlin** with the **Skynet v9** firewall add-on. It reads Skynet's local history and keeps a long-term, searchable copy on your own Linux or Docker host. It is read-only: it never changes router rules, Skynet settings or firewall state.

This guide takes you from a supported router to a running dashboard using Docker. For the one-line bare-metal or Raspberry Pi installer, see the [setup page](https://argus.labsmith.dev/setup). For every configuration option, see [Setup](setup.md). For the screens, see [Web UI](webui.md). If something goes wrong, see [Troubleshooting](troubleshooting.md).

## What you need

- A supported ASUS router running **Asuswrt-Merlin**.
- **Skynet v9** installed on the router, with **Packet Logging** enabled so Skynet writes `history.db`.
- A writable USB drive on the router for Skynet's data.
- SSH access to the router for the initial setup.
- A Linux host, VM, NAS or Raspberry Pi with Python 3.10+ and `openssh-client` (one-line installer), or **Docker Engine** with **Docker Compose v2** (`docker compose version` works).
- Network access from the ARGUS host to the router's SSH port (usually 22) and from your browser to the ARGUS port (default **8099**).

ARGUS has an **optional admin login** (off by default; enable it in **Setup → Access control**). Keep it on your LAN or a private Tailscale tailnet, and put HTTPS in front if you enable login and need it beyond the LAN. Do not publish it on the public internet.

The full supported-router table, matching Asuswrt-Merlin and Skynet requirements, is in the main [README](../README.md#supported-routers).

## Step 1: prepare the router

1. **Enable SSH (LAN only).** In the router WebUI go to **Administration → System**, set **Enable SSH** to **LAN only**, choose the port (usually 22) and note the router login name.
2. **Enable packet logging.** In Skynet's WebUI open **Statistics → Packet Logging**, or run this over SSH:

   ```sh
   sh /jffs/scripts/firewall settings logmode enable
   sh /jffs/scripts/firewall collect
   ```

3. **Create a dedicated SSH key on the ARGUS host.** ARGUS needs a key it can use unattended, so leave the passphrase empty:

   ```sh
   mkdir -p /srv/argus/ssh
   cd /srv/argus/ssh
   ssh-keygen -t ed25519 -f argus_key -N ""
   ```

4. **Authorize the public key on the router.** Copy the contents of `argus_key.pub` into **Router WebUI → Administration → System → SSH Authentication Key**, then apply. Keep `argus_key` private and never commit it.

5. **Test the connection from the ARGUS host:**

   ```sh
   ssh -i /srv/argus/ssh/argus_key admin@192.168.1.1 \
     "nvram get productid; grep -o 'skynetloc=[^ ]*' /jffs/scripts/firewall-start"
   ```

   Replace `admin` and `192.168.1.1` with your router login and address. You should see the router model and the Skynet folder path.

## Step 2: get ARGUS onto the host

Clone the repository (or copy the source folder) to the Docker host, for example `/srv/argus`:

```sh
sudo git clone <your-repo-url> /srv/argus
cd /srv/argus
```

No database container is needed. ARGUS uses one SQLite file inside its `data/` folder.

## Step 3: create the compose stack

The repository includes a generic example in `docker/docker-compose.yml`. Keep it in the `docker/` folder and adjust it on the Docker host with paths and environment values that match your setup; relative build and volume paths point up to the repo root:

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
      TZ: America/New_York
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

Change:

- `TZ` to your local timezone (optional; timestamps are stored in UTC and shown in your browser's timezone).
- `192.168.1.10` in `ports` to the LAN IP of the Docker host (or use `"8099:8099"` if you want Docker to listen on all interfaces).
- `../ssh:/ssh:ro` if your SSH key lives somewhere else.

Create the data folder and make sure the container user can write to it and read the key:

```sh
mkdir -p /srv/argus/data
sudo chown -R 1000:1000 /srv/argus/data
sudo chown 1000:1000 /srv/argus/ssh/argus_key
chmod 600 /srv/argus/ssh/argus_key
```

## Step 4: start ARGUS

```sh
cd /srv/argus
sudo docker compose -f docker/docker-compose.yml up -d --build
```

Check the logs:

```sh
sudo docker compose -f docker/docker-compose.yml logs -f argus
```

Check the health endpoint from the Docker host (adjust the address and port):

```sh
curl http://192.168.1.10:8099/healthz
```

A healthy instance prints `ok`.

Open `http://192.168.1.10:8099/` in your browser. The first sync can take a little while while ARGUS snapshots Skynet's `history.db` and copies the existing history into its own store.

## Step 5: connect from the Setup tab

Open the **Setup** tab in ARGUS.

1. Under **Configuration** choose the connection method:
   - **PULL (SSH)** — ARGUS connects to the router every 30 seconds. This is the default and reads everything over SSH, including router Tailscale status and peer traffic.
   - **PUSH** — a small agent on the router sends new data every minute. You install it once over SSH and can then turn SSH off. It sends Skynet history, router info and clients, and router Tailnet data when Tailscale is installed.
2. For **PULL**, fill in the router address, SSH port, SSH user and key path (default inside the container: `/ssh/argus_key`). Click **Save & apply**, then **Test connection**. A successful test shows the router model, firmware and Skynet folder, and checks for `history.db`, `settings.js`, `lists/` and `sqlite3`.
3. For **PUSH**, enter the address the router can reach (usually `http://<docker-host-lan-ip>:8099`), click **Prepare install command**, copy the one-line command, run it in a temporary SSH session on the router, then disable SSH again. See [Setup](setup.md#7-push-mode-router--argus) for the full walkthrough.
4. Leave **Skynet folder** blank unless auto-detection fails. ARGUS reads `skynetloc=` from the router's `firewall-start` hook.

When the connection status shows the router and a recent snapshot, the **Overview** tab starts filling in.

## Step 6: tune the basics

From the same Setup tab:

- **History retention (days)** — 1 to 3650 days. Default: 365 days. The **Automatic cleanup** checkbox controls whether data older than that is deleted automatically.
- **WAN exposure (Shodan)** — optional and off by default; sends your router's WAN IP to Shodan's free InternetDB about once an hour.
- **Skynet, TAILMON & Merlin updates** — checks GitHub and Asuswrt-Merlin's stable download list six times a day for newer versions and flags them on the **Update** tab. Nothing about your router is sent.
- **Storage & cleanup** — shows database size, event count and data span, and lets you purge old data.

Optional features are covered in [Setup](setup.md):

- **Tailscale / Tailnet** — works in both pull and push modes, or with a snapshot file or LocalAPI socket.
- **Push mode** — the router-side agent and updates.
- **Reverse proxies and HTTPS** — Caddy or another proxy, or `tailscale serve`.
- **Tailnet-only access guard**.

## Next steps

- [Setup guide](setup.md) — all configuration fields, both connection modes, Docker details, Tailscale, push agent and upgrades.
- [Web UI guide](webui.md) — every tab explained with screenshots.
- [Troubleshooting](troubleshooting.md) — connection, Docker, permissions, push mode, Tailscale and database problems.

## Quick checklist

- [ ] Supported ASUS router on Asuswrt-Merlin with Skynet v9
- [ ] Packet Logging enabled and `history.db` present
- [ ] SSH enabled on the router, key authorized, key test passes
- [ ] Docker host can reach the router on SSH and your browser can reach port 8099
- [ ] Compose stack running, `/healthz` returns `ok`
- [ ] Setup tab connection test passes
- [ ] Retention set as desired (default 365 days)
- [ ] ARGUS reachable only on your LAN or tailnet
