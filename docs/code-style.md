# Code style and review standards

ARGUS is a small standard-library Python + SQLite application with a single-page
frontend. Keep it readable, annotated and fast.

## Annotated, human-readable code

- **Docstrings:** modules, classes and functions that do real work get a short
  docstring describing inputs, outputs and side effects.
- **Comments explain why:** document trust boundaries, security decisions, data
  invariants, unusual router/Skynet quirks and non-obvious workarounds. Do not
  narrate obvious assignments.
- **Names and structure:** use descriptive names; split long handlers into small
  helpers; avoid duplicated logic and dead code.
- **No leftovers:** no debug prints, commented-out code, TODOs without an issue,
  or committed runtime data/secrets.
- **Frontend:** keep section comments in `index.html`, escape every value that
  reaches `innerHTML` through `esc()` and prefer `textContent` for plain text.

## Code review and optimization

Every code review includes a performance/optimization pass. Look for:

- Files parsed on every request that can be cached by mtime/size (for example
  `auth.json` and `devices.txt`).
- Repeated API calls or duplicate config fetches in the UI.
- Full-table scans and unbounded in-memory result sets; use indexes, limits,
  chunked iteration and SQL aggregation.
- Hot-path DOM work: full-document scans, repeated table wrapping, chart redraws
  on hidden tabs and un-debounced search filters.
- Unbounded maps, queues, body sizes or decompression; cap before allocating.
- Race conditions: config read-modify-write, shared temp filenames and shared
  SQLite connections.

Security-sensitive code (authentication, sessions, cookies, request bodies,
subprocesses, SQL and secret storage) must document the trust boundary and
validate every input before use.

## Local checks

```sh
python3 -m py_compile app.py auth.py store.py dns_service.py mcp_service.py crowdsec_service.py tools/*.py
# extract inline scripts from index.html, then node --check each one
```
