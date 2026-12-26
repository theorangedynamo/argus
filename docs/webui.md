# ARGUS web UI guide

ARGUS opens as one page with fifteen top-level views. Everything is read-only and local: no account, no external CDN, no third-party scripts. The page works on desktop and mobile, with dark and light themes.

Screenshots below use synthetic demo data.

## Shared layout

- **Header**: ARGUS wordmark and tagline, the active viewer (LAN or tailnet), the **Dark / Light** theme toggle and the status pill (**PROTECTED**, **LOADING**, **OFFLINE**).
- **Tabs**: Overview, Traffic, Attackers, Lists & Rules, Activity, IoT, Protection, DNS, Apps, Clients, Events, Tailnet, Investigate, Update, Setup, Notify, About. Setup includes router connection, DNS filtering, MCP server access, Access control and updates; Notify includes channels, alert rules, quiet hours, digests and delivery log.
- **Time range bar**: shared by the data tabs — **24 h**, **7 d**, **30 d**, **90 d** and **From / To** custom dates. Clients, Investigate, Setup, Notify and About hide it; Tailnet uses it for its traffic chart.
- **Export buttons**: where present, download the current dataset as CSV or JSON for the selected range.
- **Footer**: tagline, credits for Asuswrt-Merlin and Skynet, and the author link.
- **No sign-in**: ARGUS is meant for a trusted LAN or tailnet. Setup explains the optional tailnet-only guard.

Overview in dark mode:

![ARGUS Overview, dark mode](screenshots/overview-dark.png)

Overview in light mode:

![ARGUS Overview, light mode](screenshots/overview-light.png)

## Overview

The landing page answers "what is happening on my network right now?" for the selected range.

- **Summary cards** for inbound blocks, outbound blocks, invalid packets, IoT blocks and firewall/list drops. Each card shows the total and a short breakdown under it.
- **Event strip**: total events in the window, number of inbound countries, last snapshot time, retention setting and the Skynet version.
- **Activity chart**: blocked traffic over time, split by event kind.
- **Attack-origin world map**: bubbles for inbound source countries, with a country ranking alongside. The map is bundled in `world.js`, so it works without internet access.
- **Top lists**: top source IPs, countries, destination ports and recent blocks. Inbound sources carry a country label and the Skynet reason that blocked them (malware feed, country zone, manual rule, etc.).
- **Router strip**: model, firmware version, uptime, LAN address and live WAN details (interface, protocol, IP, gateway, DNS, connected/active badges; dual-WAN failover or load-balance when configured).
- **WAN exposure (Shodan)**: only shown when enabled in Setup. Displays the router's public IP, whether Shodan has a record, open ports, hostnames, CPEs, tags and CVEs, with a **Check now** button.
- **No update banner on Overview**: update status lives on the **Update** tab. The event strip shows the installed Skynet and TAILMON versions.
- **Refresh**: the collector updates from the router and the page polls the API; the status pill reflects whether the data is fresh.

## DNS

The **DNS** tab shows what a DNS filter is blocking. **AdGuard Home** and **Pi-hole v6** are supported; **Diversion** is shown as a *Coming soon* provider card.

- Provider cards report whether the source is live, available, not configured, disabled, failed or coming soon.
- Summary cards show DNS queries, blocked queries, block rate, blocked domains and clients from the enabled provider's stats window.
- Top blocked domains, top clients and the filter/reason that blocked them.
- Recent DNS activity table with time, device, domain, type, verdict, filter/rule and answer, plus search and verdict filters.
- ARGUS stores blocked events in `data/dns.db` as it polls every 60 seconds (plus rewrites and allowed queries when enabled); AdGuard's query log is an in-memory buffer and Pi-hole keeps its own query database, so ARGUS history starts when polling begins.
- Read-only: ARGUS never changes DNS filters, Pi-hole blocklists or block rules.

## Traffic

![ARGUS Traffic tab](screenshots/traffic-dark.png)

A deep look at blocked and outbound traffic for the selected range:

- activity over time by event kind and bytes;
- protocol mix and TCP flag breakdown;
- top source ports, destination ports and ICMP types;
- blocks by interface (WAN, LAN, VPN) and drops by firewall filter;
- a **day × hour heatmap** to spot when attacks or repetitive blocks happen;
- export of the current traffic dataset.

Counts are logged packet events and can differ from Skynet's headline counters, which reset when firewall rules rebuild.

## Attackers

![ARGUS Attackers tab](screenshots/attackers-dark.png)

Focuses on the sources hitting the router:

- unique inbound sources and countries;
- **repeat offenders** active on two or more days;
- **port scanners** (many destination ports from one source);
- ranked table with country, block count, days active, destination-port fan-out and first/last seen.

Use the export buttons to take the attacker list into a spreadsheet or ticket.

## Lists & Rules

![ARGUS Lists & Rules tab](screenshots/lists-dark.png)

A read-only view of what Skynet is enforcing and how healthy its sources are:

- **threat feeds** with state (current/cached/failed/excluded), usable entry count, last checked and last changed, and source URL;
- **country zones** with range/entry counts and update state;
- **manual rules and groupings** with created/expiry information where present;
- **AI-Protection verdict domains** loaded from Skynet's `.aiprotect` data.

ARGUS never edits these. Use Skynet's WebUI or the `firewall` CLI to change rules.

## Activity

![ARGUS Activity tab](screenshots/activity-dark.png)

The audit trail:

- Skynet action log entries (the latest 200 from the router's activity feed);
- a timeline of **settings changes** captured whenever `settings.js` changes, so you can see what changed and when;
- banned-set growth and other counters that show how enforcement is evolving.

## IoT

![ARGUS IoT tab](screenshots/iot-dark.png)

The Skynet IoT registry in one place:

- selected IoT devices with online/offline/blocked state;
- recent IoT-origin blocks with source hostname;
- a quick way to see whether a device is isolated from WAN traffic and whether it has been hitting blocked destinations.

## Protection

![ARGUS Protection tab](screenshots/protection-dark.png)

Trend Micro AiProtection events plus AiProtection posture, signatures/rules and WAN exposure (router/firmware and Skynet versions now live on the Update tab):

- event timeline and totals for AiProtection categories (malicious sites, botnet/C&C, vulnerability protection, etc.);
- top targeted destinations, clients and categories in the selected range;
- **security posture** panel: firmware, signature and DPI versions, and whether key protections are enabled or disabled;
- AiProtection domains tracked in Lists & Rules;
- searchable through Investigate and exportable where the dataset supports it.

## Apps

![ARGUS Apps tab](screenshots/apps-dark.png)

The router's Trend Micro Traffic Analyzer (DPI) data:

- total download/upload bytes in the selected range;
- top apps and top categories with horizontal bar lists;
- bandwidth over time (hourly or daily depending on range);
- per-device table showing each device's traffic and top apps.

The router keeps DPI history for a limited time; ARGUS stores the hourly rollups it collects. If no data exists for a window, widen the range or wait for the next sync.

## Clients

![ARGUS Clients tab](screenshots/clients-dark.png)

Wi-Fi and wired devices on your network:

- current wireless clients with signal, connection info and online state;
- DHCP leases and custom device names;
- first seen / last seen tracking and a **new device** flag (7-day and 24-hour highlights);
- MAC address detail drawer with related events, AiProtection hits, Skynet IoT state and rules;
- clickable IPs open the Investigate drawer.

## Events

![ARGUS Events tab](screenshots/events-dark.png)

Router syslog in one searchable table:

- categories such as login/auth, firewall, VPN, DHCP, DNS, AiProtection, system and service events;
- severity, timestamp and message text;
- category totals and filters for the selected window;
- the latest 400 matching rows, newest first, with export.

## Tailnet

![ARGUS Tailnet tab](screenshots/tailnet-dark.png)

Optional Tailscale visibility, read-only:

- **Tailnet traffic**: bytes from/to tailnet, current rates, active peers, and a traffic chart for the selected range. These are the router's counters, so they cover traffic routed through the router as a subnet router or exit node, not direct peer-to-peer traffic elsewhere.
- **Collector node** card: the device whose Tailscale status ARGUS is reading (normally your router), the tailnet suffix and backend state.
- **Devices online / total** cards and a filterable device table: hostname, tailnet IP, OS, online status, last seen, tags/routes/exit-node flags and per-device traffic.
- Data sources show in the header: **router SSH** (pull mode), **router push agent** (push mode), **snapshot file** or **LocalAPI socket**.
- 100.x and Tailscale IPv6 addresses are recognized in Clients and Investigate and shown by device name.

The first router sample sets a baseline, so rates appear after the second sample.

## Investigate

![ARGUS Investigate tab](screenshots/investigate-dark.png)

One search box across everything ARGUS stores. Enter an IP address, MAC address, domain, client name or Tailscale name and click **Investigate**.

The detail panel can include:

- inbound/outbound block events and traffic totals for an IP;
- whether the address is in Skynet's loaded lists and why it was blocked;
- related AiProtection events, DPI app usage and router events;
- matching client records, DHCP leases, IoT state and MAC details;
- DNS blocks with a result-type filter (All, Skynet, DNS blocks, AiProtection, Clients, IoT, Apps, Rules, Router events, Tailnet);
- Tailscale device records for tailnet addresses or names;
- Skynet rule matches and country information.

Use the **Export** buttons on data tabs for range-based datasets, or click any IP/MAC in tables to open the same detail drawer.

## Setup

![ARGUS Setup tab](screenshots/setup-dark.png)

Everything you configure from the browser:

- **Status cards**: connection state, router/firmware, Skynet folder in use, router history state, and SSH key or push agent status.
- **Configuration**:
  - two connection-method cards, **PULL** and **PUSH**, that explain what each method covers, including Tailscale;
  - pull fields: router address, SSH port, SSH user, private-key path, Skynet folder, snapshot interval, lists interval;
  - shared fields: history retention, automatic cleanup, WAN exposure (Shodan), Skynet, TAILMON & Merlin update checks;
  - **Test connection**, **Save & apply**, and an optional paste-a-key box (write-only, for trusted networks).
- **Router pushes to ARGUS** (shown in push mode): agent status, last push, rows sent, push address, **Prepare install command**, the numbered install steps, Tailnet-in-push instructions, **Prepare uninstall command**, and push troubleshooting.
- **Tailscale access**: Tailscale status, device count, tailnet-only guard and viewer; copyable `tailscale serve` and guard snippets; pull/push instructions; snapshot/socket fallback.
- **Storage & cleanup**: database size and WAL, events stored, data span, auto-cleanup state, purge selector and result line.
- **Router setup (SSH method)** (pull mode): a numbered guide for requirements, enabling SSH, creating/authorizing a key, enabling Skynet Packet Logging, compose, reverse proxy and troubleshooting.
- The page never displays private key material, key paths or passwords.

## Notify

![ARGUS Notify tab](screenshots/notify-dark.png)

The **Notify** tab holds everything related to alerts and notifications:

- **Channels**: Pushover, ntfy, Webhook, Email (SMTP) and Telegram cards. Each card has an enabled toggle; disabled channels are collapsed and enabling one expands its connection fields, minimum severity and **Test** button. Secrets are write-only: a saved secret is never shown and leaving the field blank keeps it.
- **Save notification settings**: writes channel, rule, quiet-hour and digest settings.
- **Alert rules**: 13 collapsible rule cards, all unchecked and collapsed by default. Checking a rule expands its thresholds, severity, cooldown in minutes and per-rule channel checkboxes; unchecking collapses it again. No channels checked means all enabled channels that meet the rule severity.
- **Quiet hours & digest**: quiet-hours window (critical alerts still send) and a daily or weekly digest with time, weekday selector and optional channel selection.
- **Recent notifications**: the latest deliveries and failures with time, event, severity, channel, status and message or error.

## About

![ARGUS About tab](screenshots/about-dark.png)

The project background and credits:

- **Hero**: ARGUS name, acronym and animated radar mark.
- **What ARGUS builds on**: a two-column table with each original technology on the left (Asuswrt-Merlin, Skynet, Trend Micro AiProtection, ASUS Traffic Analyzer, Tailscale + TAILMON, ipdeny, Shodan InternetDB, AdGuard Home DNS filtering, software release feeds, notification services) and what ARGUS adds on the right, including how the Notify tab uses Pushover, ntfy, Telegram, SMTP email, webhooks and the signed AI agent webhook.
- **Supported routers**: series table split between main Asuswrt-Merlin firmware and Gnuton's fork, with a link to the Asuswrt-Merlin Supported Devices wiki and the TAILMON note.
- **How it works**: a node/arrow diagram of the PULL and PUSH paths from router to page.
- **Limits & independence**: read-only behaviour, blocked-traffic-only scope, Skynet/Asuswrt-Merlin requirement, data caveats and privacy notes.
- **Credits & acknowledgements**: cards for Project ARGUS, Asuswrt-Merlin, Skynet, Trend Micro AiProtection and Tailscale/TAILMON, plus the support link.

## Mobile and accessibility

- The layout stacks panels on phones; wide tables scroll inside their panels.
- Tabs wrap on narrow screens; the header collapses into a compact layout.
- All controls have visible labels or accessible names; charts include text summaries in their cards/tables.
- The theme choice is stored in browser local storage (`argus-theme`).

## CrowdSec decisions

When CrowdSec is configured in Setup, the **Protection** tab shows active decisions (value, scope, type, scenario, origin and expiry) and **Investigate** includes matching decisions for IPs and text. ARGUS never calls bouncers or changes router/firewall rules. Optionally, with a machine login and **Event push** enabled in **Setup → CrowdSec**, ARGUS posts alerts for repeat inbound attackers (`crowdsecurity/argus-inbound-repeat`) to the LAPI so CrowdSec's own profile creates a local ban; see [Setup](setup.md#crowdsec-lapi-integration-optional).
