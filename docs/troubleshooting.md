# ARGUS troubleshooting

This guide covers common problems with Docker, the router connection, Skynet data, push mode, Tailscale, storage and the web UI. For installation steps, see [Getting started](getting-started.md) and [Setup](setup.md).

## First checks

Run these from the repo root on the Docker host before changing anything:

```sh
# Container state and recent logs
sudo docker compose -f docker/docker-compose.yml ps
sudo docker compose -f docker/docker-compose.yml logs --tail 100 argus

# Health endpoint (adjust host/port)
curl -i http://192.168.1.10:8099/healthz

# Router SSH from the Docker host
ssh -i /srv/argus/ssh/argus_key admin@192.168.1.1 \
  "nvram get productid; grep -o 'skynetloc=[^ ]*' /jffs/scripts/firewall-start"
```

ARGUS also writes `/data/status.json` with the collector's last attempt, last success and errors. The Setup tab shows the same state in readable form.

For full tracebacks, run a temporary debug copy or set `ARGUS_DEBUG=1` in the container environment, then read the logs and API responses. Remove it when finished; production should leave debug off.

## Container and Docker problems

### Container exits immediately or restarts in a loop

Check logs from the repo root:

```sh
sudo docker compose -f docker/docker-compose.yml logs --tail 100 argus
```

Common causes:

- **Port already in use**: another service uses 8099 on the host IP. Change the left side of the `ports` mapping or stop the other service.
- **Bad `docker/docker-compose.yml` YAML**: run `sudo docker compose -f docker/docker-compose.yml config` to find the syntax error.
- **Volume permission error**: the container runs as UID/GID 1000 and cannot create `/data/skynet.db`. Run:

  ```sh
  sudo chown -R 1000:1000 /srv/argus/data
  sudo chmod 755 /srv/argus/data
  ```

- **Build failure**: the Dockerfile installs `openssh-client` during build, so the build host needs package-repository network access. Retry the build; check the first error near the top of `docker compose -f docker/docker-compose.yml build`.

### `healthz` works but the page is blank or partly blank

- Open the browser developer console and check for JavaScript errors or failed API calls.
- Make sure you opened the dashboard URL, not a proxy path that strips `/world.js` or `/api/...`. Put the reverse proxy on the root path.
- Hard-refresh once after an upgrade so the browser does not use old JavaScript.

### Browser cannot reach the page

- Confirm the `ports` mapping and that the host firewall allows the port on the LAN.
- If you bound `192.168.1.10:8099:8099`, browse to `http://192.168.1.10:8099/`. If you bound `8099:8099`, use the Docker host's reachable address.
- If using a reverse proxy, confirm the proxy upstream points at `http://<docker-host>:8099`.

### Permission errors reading the SSH key

- The key must be readable by UID 1000 inside the container. On the host:

  ```sh
  sudo chown 1000:1000 /srv/argus/ssh/argus_key
  chmod 600 /srv/argus/ssh/argus_key
  ```

- Confirm the compose mount (`./ssh:/ssh:ro`) actually places the key at the path configured in Setup (default `/ssh/argus_key`).
- `Test connection` may report a missing key; the Setup tab deliberately shows only that the key exists, never its path or contents.

### Container memory or database growth

- Default `mem_limit: 192m` is fine for most home installs. If you keep a very large history or get OOM kills, raise it.
- Check **Setup → Storage & cleanup** for database size, event count and span. Shorten history retention or purge old data there.
- The database only grows with stored data; running the container does not keep copies of old databases.

## Router and SSH connection problems

### `Test connection` fails with SSH errors

Work through these from the host first:

1. **Network reachability**: `nc -w 3 192.168.1.1 22` or `ssh -v -i ... admin@192.168.1.1`. Router SSH should be **LAN only**.
2. **Wrong username or port**: use the router login (often `admin`) and the SSH port from **Administration → System**.
3. **Key not authorized**: paste the public key into **Administration → System → SSH Authentication Key** and apply. Use a fresh terminal after changes.
4. **Key permissions**: `chmod 600` and owned by the container UID. A key readable by other users is rejected by SSH.
5. **Host key problem**: if the router was replaced or reset, remove the old host entry from known hosts or let ARGUS's SSH client accept the new key. ARGUS runs `ssh` inside the container with its own known_hosts under `/data`.
6. **Too many failed attempts**: ASUS SSH brute-force protection can drop port 22 for a few minutes after repeated failures. Wait, then try once with verbose SSH output (`ssh -v`). Do not retry in a loop; each retry extends the lockout.

### SSH works, but `history.db` is not found

ARGUS needs Skynet v9's SQLite Block History:

- Confirm Packet Logging is enabled: Skynet WebUI → **Statistics → Packet Logging**, or `sh /jffs/scripts/firewall settings logmode enable`.
- Confirm the Skynet folder contains `history.db`, `webui/settings.js` and `lists/`.
- Find the folder from the router hook: `grep skynetloc /jffs/scripts/firewall-start`.
- Leave **Skynet folder** blank in Setup for auto-detection. If auto-detection fails, enter the absolute router path, for example `/tmp/mnt/SKYNET/skynet` (the path must exist on the router at the time ARGUS reads it).
- Older Skynet versions or a fresh Skynet install with no packet logging history may not have `history.db` yet. Enable logging and let Skynet collect for a minute.

### Connection status says SSH works, but the Overview stays empty

- The first full history sync can take some time on a large `history.db`. Wait for the next collector cycle and refresh the page.
- Check the selected range. A fresh install may only have events in the last few minutes; choose **24 h** or a custom range.
- Verify time: the browser shows times in local timezone, while range boundaries and rollups use stored UTC timestamps. A wrong host clock shows events at unexpected times.
- Check **Setup → Storage & cleanup** for event count and data span.
- Check the collector log for a short error. `ARGUS_DEBUG=1` returns a full traceback from API errors and logs it.

### Router extras tabs are empty or stale

Protection (AiProtection), Apps (Traffic Analyzer), Clients, and Events (syslog) read router files and endpoints that vary by firmware, model and enabled features:

- Make sure the relevant router feature is enabled (AiProtection, Traffic Analyzer, logging).
- In pull mode, wait one collector cycle; extras refresh every 60 to 1800 seconds depending on the feed.
- In push mode with SSH fully disabled, some router-file extras cannot be read unless the push agent sends them; the UI should show a clear note instead of failing. Use pull mode if you need those tabs.
- Traffic Analyzer data is kept by the router for a limited period; ARGUS stores hourly rollups it has collected.

## Push mode problems

### Router setup shows no agent status / waiting for first push

- Confirm the router can reach the push address:

  ```sh
  curl -s -o /dev/null -w '%{http_code}' http://<docker-host>:8099/healthz
  ```

  It should print `200`. Use the plain HTTP address on the LAN; an HTTPS hostname may fail certificate validation on the router.
- Re-check the **Address the router will push to** field and save.
- Re-run the install command from Setup; it is safe to run again.
- On the router, check the agent log inside the Skynet folder: `<Skynet folder>/argus_push.log`.

### First push did not complete

The installer prints an error when `/jffs` state was not written. Check:

- The router has `sqlite3`, `curl`, `openssl` and `cru` (Merlin stock tools).
- `/jffs/scripts` exists (JFFS custom scripts are enabled).
- The Skynet folder with `history.db` was found.
- ARGUS is in push mode (Setup shows **Push mode is active**).

### “push mode is not enabled in ARGUS” (HTTP 409)

ARGUS was switched back to SSH pull after the push agent was installed. Either select **Router pushes to ARGUS** in Setup and save, or switch to pull mode and remove the push agent from the router.

### Agent goes stale after a router reboot

- Cron entries created with `cru` are lost on reboot; the installer adds a line to `/jffs/scripts/services-start` that re-adds `ARGUS_PUSH` at boot.
- If the router rebooted before `services-start` was written, or a firmware/JFFS reset wiped it, run the install command again.
- Check `ps` or cron on the router (`cru l`) and the log file in the Skynet folder.
- The Setup card shows **stale** when no push has arrived in the last 10 minutes.

### Tailnet data does not appear in push mode

- The router must run Tailscale and the agent must be installed from this version or newer. Older agents do not send the tailnet feed: click **Prepare install command** and paste the new command once.
- The agent checks `/opt/bin/tailscale` first, then `tailscale` in PATH. TAILMON installs `/opt/bin/tailscale`.
- No Tailscale on the router? Use the snapshot file or LocalAPI socket fallback in [Setup](setup.md#8-tailscale-and-the-tailnet-tab).
- After updating the agent, the Tailnet tab shows source `router push agent`. Give it one minute; the first sample is a baseline with zero rates, and the second sample produces rates and traffic history.
- Tailscale status errors are logged in `<Skynet folder>/argus_push.log` with a `tailnet HTTP` prefix.
- Persistence: the agent survives normal Asuswrt-Merlin firmware updates and Tailscale/TAILMON updates. A factory reset, JFFS format or USB reformat requires reinstalling Tailscale and/or the push agent.

### Removing push mode

Click **Prepare uninstall command**, enable SSH on the router briefly, and paste the command. It removes the agent, config, cron and services-start line. Then switch ARGUS back to pull mode.

## Tailscale and Tailnet tab problems

### Tailnet tab says `not configured` / `No Tailscale status yet`

- In pull mode: confirm Tailscale (or TAILMON) is running on the router and SSH works. The collector runs `tailscale status --json` over SSH.
- In push mode: update the push agent with the install command. The agent sends the status every minute when Tailscale is detected.
- Without router Tailscale: use the snapshot file command or mount the Tailscale LocalAPI socket as described in [Setup](setup.md#8-tailscale-and-the-tailnet-tab).
- If `tailscale status` fails on the router because the service is down, restart Tailscale/TAILMON; the next collector cycle should recover.

### Tailnet traffic shows zero or no rates

- The first sample is a baseline (deltas are zero until a second sample arrives). Wait at least two `TAILNET_TRAFFIC_INTERVAL` cycles.
- Router-side counters reflect traffic routed through the router as a subnet router or exit node, not direct peer-to-peer traffic between other devices.
- Snapshot and LocalAPI fallback give device presence only, not router-side traffic counters.
- If traffic stops updating, check the router Tailscale service and the collector log; a service restart resets counters and ARGUS treats the new value as a fresh baseline.

### Page returns 403 or says access is restricted

`ARGUS_TAILNET_ONLY=1` only allows loopback and Tailscale addresses. If you connect from a LAN address, add that CIDR to `ARGUS_TAILNET_ALLOW` or access ARGUS through `tailscale serve`/a tailnet client. `/healthz` remains open. `ARGUS_TRUSTED_PROXIES` controls when `X-Forwarded-For` is trusted; only set it to proxies you control.

### Viewer name is missing behind a proxy

`Tailscale-User-Login` and `Tailscale-User-Name` are trusted only when the request arrives from loopback (for example, `tailscale serve` on the same host). Other clients are matched by tailnet IP to the device in the snapshot. Make sure the proxy forwards the headers and connects from loopback.

## Data, storage and time

### `store not ready` or API returns 503/500

- This appears briefly while the database is opening or when `/data` is not writable. Check permissions and container logs.
- With `ARGUS_DEBUG=1`, API errors include a full traceback; read the first line and fix the path or permission issue.
- Do not delete individual files inside `data/` while a container is running. Stop the container first, back up, then repair.

### Backup strategy

- Stop the container and copy the whole `data/` folder, or use SQLite `.backup`; `data/skynet.db` is the important file.
- Never copy only `skynet.db` while the container is running if WAL files exist; the copy can be inconsistent.
- Keep backups private: the database contains local network history and block events.

### Purge does too little or too much

- **Setup → Storage & cleanup → Purge old data** deletes rows older than the chosen cutoff, including old notification log entries, and compacts the database; current-state tables such as feeds, country zones, rules, IoT and AiProtection lists are kept.
- Automatic cleanup runs each day when enabled. Uncheck **Automatic cleanup** if you want to keep everything until a manual purge up to the 10-year maximum.
- Changing retention does not immediately delete data; the next prune/purge applies it.

### Time zone confusion

- Store and range calculations use UTC; the browser formats timestamps in local time.
- Set `TZ` in compose to the timezone you want for logs/processes. It does not change stored timestamps.
- If the Docker host clock is wrong, chart hours and event times are wrong. Check `date` on the host and NTP.

## Notification problems

### No notification arrives

1. Open the **Notify** tab and confirm the channel is **Enabled** and its **Test** button reports `✓ sent`.
2. Check the channel's minimum severity: a `warning` channel will skip `info` events. Check the rule severity and whether the rule is enabled; all rules are off by default, so tick the rule card first.
3. Check **Recent notifications**. A `suppressed` row means quiet hours blocked a non-critical alert; a `failed` row includes the channel's error; `no_channels` means no enabled channel matched.
4. Confirm at least one rule condition is met. For example, port scan default requires 50 distinct destination ports in 10 minutes; attack spike requires 500 inbound events in 10 minutes.
5. Cooldowns and entity keys suppress repeats. Delete the relevant row from `alert_state` in `data/skynet.db` only if you intentionally want to reset a rule (stop ARGUS first and back up the database).

### Test button fails

- **Pushover**: check the API token and user key; both are masked after saving, so re-enter them if you changed accounts.
- **ntfy**: server URL must start with `http://` or `https://`; topic is required; include an access token if the topic is protected.
- **Webhook**: URL must be reachable from the ARGUS container, not just from your browser. The request times out after 12 seconds.
- **SMTP**: check host, port, TLS mode and credentials. `starttls` commonly uses 587; `ssl` commonly uses 465. Many providers require an app password rather than the account password.
- **Telegram**: bot token and chat ID must be exact; the bot must be able to message that chat.

### A digest did not send

- Confirm **Digest** is enabled and the time has passed in the container timezone (`TZ`).
- The scheduler stores `digest:daily` or `digest:weekly` in `alert_state`; it sends at most once per schedule period.
- Check Recent notifications for a `digest` row with `sent` or `failed`.
- Digest channels are optional: leave all unchecked to use all enabled channels.

### Notify does not show saved secrets

That is expected. Secrets are write-only: API responses report `has_token`, `has_password`, `has_secret`, `has_bot_token` or `has_user` as booleans and never return the values. Leave a secret field blank while editing other settings to keep the saved value.

### Settings change is visible to other users

ARGUS login is off by default. Anyone who can reach ARGUS on the LAN or tailnet can edit channel settings, rules, compose settings and retention. Enable **Setup → Access control**, or keep ARGUS on a trusted network or behind a private proxy/tailnet guard.

### Request blocked with "invalid host" or 403 origin not allowed

ARGUS rejects foreign `Host` headers (DNS rebinding) and cross-site browser POSTs. Use `http://<lan-ip>:8099`, `localhost`, a dotless LAN name, or a `*.local` / `*.lan` / `*.home.arpa` / `*.ts.net` name. For any other hostname, set `ARGUS_ALLOWED_HOSTS=your.hostname` in the container environment and restart ARGUS. API clients must send `Content-Type: application/json`; browser writes must be same-origin (no cross-site fetch or form).

## Web UI problems

- **Charts/map missing**: confirm `/world.js` loads (hard-refresh; check reverse proxy path rewriting). The page has no external CDN dependencies.
- **Theme toggle does not persist**: browser private mode or blocked `localStorage`; check browser storage settings.
- **Tabs overflow on desktop**: 15 tabs fit on one row at 1400 px; narrow screens wrap intentionally. Use a wider window for one-row navigation.
- **Range bar hides on some tabs**: Clients, Investigate, Setup and About do not use the time-range bar; Tailnet does for its traffic chart.
- **Export returns empty CSV/JSON**: no rows exist in the selected range/dataset, or the server's store is not ready. Widen the range and check the status pill.
- **Table is cut off on mobile**: wide tables scroll horizontally inside their panel; rotate the phone or use the table scroll container.
- **Old UI after upgrade**: hard refresh; the page is static and may be cached by the browser or reverse proxy.

## Debug mode and logs

Set `ARGUS_DEBUG=1` (compose environment) for a debug instance:

- startup log line: `ARGUS listening on :8099 (debug mode: ARGUS_DEBUG on)`;
- collector tracebacks in container logs;
- API error responses include the full traceback in the `error` field.

Never expose a debug instance to untrusted networks; tracebacks can reveal local paths and code details. Use the separate dev stack (`docker/docker-compose.dev.yml`, port 8198, `data-dev/`) to avoid touching production data.

Useful commands:

```sh
sudo docker compose -f docker/docker-compose.yml logs --tail 200 -f argus
sudo docker compose -f docker/docker-compose.yml restart argus
sudo docker compose -f docker/docker-compose.yml down
sudo docker compose -f docker/docker-compose.yml up -d --build
```

If you cannot find the cause, capture the output of `/healthz`, `/data/status.json`, the last 200 log lines and the failing Setup action, and include them in a bug report without any private keys or tokens.
