# Debugging ARGUS

ARGUS is a zero-dependency Python app with a single-file web UI. Keep the debugging loop local and synthetic; never debug with production data or the real router SSH key.

## Quick start

```sh
# Non-demo: temp data, writes/config/auth/MCP testable, dummy router target
python3 tools/debug_harness.py

# Demo mode: same UI, every write returns 403
python3 tools/debug_harness.py --demo

# Pick a port / keep the temporary data directory
python3 tools/debug_harness.py --port 8199 --keep
```

The harness builds fresh synthetic data with `tools/build_demo_data.py`, points the router and update/DNS targets at harmless values, starts the app on `127.0.0.1` with `ARGUS_DEBUG=1`, and prints the URL. Press `Ctrl-C` to stop. The temp directory is removed unless `--keep` is used.

For browser debugging, open the printed URL and use DevTools; the app's own API is `/api/*`. For Python breakpoints, run `python3 -m pdb app.py` with the same temporary `DATA` directory and environment as the harness.

## Automated tests

```sh
python3 -m unittest discover -s tests -v
```

The suite uses only the Python standard library and synthetic fixtures:

- `UnitHelpers` — DNS summary math, day bucket helpers, auth password/session roundtrip.
- `DemoHttpTests` — `/healthz`, demo `/api/config`, overview/insights/DNS/investigate, write rejection (`403`), MCP blocked in demo.
- `NonDemoHttpTests` — config write roundtrip, MCP enable/token/read-scope/revocation/disable lifecycle.

Every fixed bug should get a regression test. Tests start their own server on a free port against a temporary data directory; they never touch the real router, DNS source, or production data.

## Dev container

```sh
docker compose -f docker/docker-compose.dev.yml up -d --build
docker logs -f argus-dev
```

`docker/docker-compose.dev.yml` uses port `8198`, a separate `data-dev` mount, and `ARGUS_DEBUG=1`. Keep production data and keys out of this stack. Use the dev container for a final integration check, then promote to prod only after the release checks pass.

## Pipeline

1. Reproduce with `tools/debug_harness.py` using synthetic data.
2. Add or update a test in `tests/` and run `python3 -m unittest discover -s tests -v`.
3. Check the browser UI at desktop and mobile widths.
4. Build the dev container and verify logs/health.
5. Run the release pre-checks (`py_compile`, inline `node --check`, public scrub, static demo build).
6. Deploy dev, then prod; verify `/app/VERSION`, `/healthz`, `/api/config`, and read-only ARGUS MCP status. Production stays `ARGUS_DEBUG` off.
