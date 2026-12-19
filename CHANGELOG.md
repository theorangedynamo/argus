# Changelog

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
