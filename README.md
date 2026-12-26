# ARGUS: Analytics, Router, Gateway, Unified Security

**Firewall analytics for ASUS routers.**

ARGUS is a free and open source (MIT) self-hosted dashboard for ASUS routers running Asuswrt-Merlin and Skynet. It keeps a long-term history of firewall blocks, attackers, devices and router events on your own hardware. No cloud account, cloud service, ads or tracking. It is read-only and independent: not affiliated with ASUS, Asuswrt-Merlin, Trend Micro or Skynet.

[**Setup instructions →**](https://argus.labsmith.dev/setup) · [Supported models](https://argus.labsmith.dev/models) · [Documentation](#documentation) · [Product info](docs/product-info.md)

## Requirements

- A supported ASUS router running [Asuswrt-Merlin](https://www.asuswrt-merlin.net/) (mainline or Gnuton's fork)
- [Skynet](https://github.com/Adamm00/IPSet_ASUS) v9 with Packet Logging enabled, SSH access and a writable USB partition
- A Raspberry Pi or another Linux server, VM or NAS (Python 3.10+ or Docker)

## Quick start

Full install and router setup are on the setup page:

**[https://argus.labsmith.dev/setup](https://argus.labsmith.dev/setup)**

It covers both install methods:

- **Method 1:** one-line curl installer for Raspberry Pi or another Linux server
- **Method 2:** Docker Compose

After installing, open the dashboard and connect it to your router in the **Setup** tab. ARGUS has an optional admin login (off by default; enable it in **Setup → Access control**) and no built-in TLS, so keep it on your LAN or tailnet unless you put it behind HTTPS.

## Screenshots

![ARGUS overview in dark mode](docs/screenshots/overview-dark.png)

*Demo data shown. More screenshots are in the [Web UI guide](docs/webui.md).*

## Documentation

- [Setup instructions](https://argus.labsmith.dev/setup) — install ARGUS and connect it to your router
- [Getting started](docs/getting-started.md) — first run with Docker
- [Setup and configuration](docs/setup.md) — all settings, pull/push modes, Tailscale, backups and upgrades
- [Web UI guide](docs/webui.md) — every tab explained
- [Product information](docs/product-info.md) — supported routers, features, architecture, files and technical details
- [Troubleshooting](docs/troubleshooting.md) — common problems and fixes
- [Code style and review standards](docs/code-style.md) — annotation and optimization expectations

## Contributing

Bug reports and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and the GitHub issue templates. Report security issues privately as described in [SECURITY.md](SECURITY.md).

## Credits

ARGUS is independent and not affiliated with or endorsed by ASUS, Asuswrt-Merlin, Trend Micro, Skynet, TAILMON, AdGuard, Pi-hole, Diversion or CrowdSec. Thanks to their maintainers:

- [Asuswrt-Merlin](https://www.asuswrt-merlin.net/) — third-party ASUS router firmware
- [Skynet](https://github.com/Adamm00/IPSet_ASUS) — firewall add-on and block history
- [TAILMON](https://github.com/ViktorJp/TAILMON) — optional Tailscale setup for routers
- [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome) — DNS filtering source for the DNS tab
- [Pi-hole](https://pi-hole.net/) — DNS sinkhole, supported via its v6 read-only API
- [Diversion](https://diversion.ch/) — router-side DNS ad blocker (support coming soon)
- [CrowdSec](https://www.crowdsec.net/) — open-source detection engine; ARGUS reads its decisions and can push repeat inbound alerts (see [Setup](docs/setup.md#crowdsec-lapi-integration-optional))
- Trend Micro AiProtection and ASUS Traffic Analyzer — router-side protection and DPI
- [ipdeny](https://www.ipdeny.com/) — IP-to-country data

Created and maintained by [theorangedynamo](https://github.com/theorangedynamo). Support: [paypal.me/theorangedynamo](https://paypal.me/theorangedynamo).

## License

MIT. See [LICENSE](LICENSE).
