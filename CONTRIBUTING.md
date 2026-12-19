# Contributing to ARGUS

Thanks for helping improve ARGUS. Bug reports, fixes and focused improvements
are welcome.

## Bugs and ideas

Open an issue using the bug report or feature request template. Include:

- ARGUS version
- Router model and firmware
- How ARGUS is deployed (Docker, host OS)
- Steps to reproduce
- Expected and actual behavior
- Relevant sanitized logs or screenshots

Remove passwords, private keys, API tokens, public IP addresses, router
configuration dumps and personal device names before posting. For security
problems, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Code standards

ARGUS keeps code human-readable and annotated:

- Add docstrings to modules, classes and functions that do real work; comments
  explain **why** (edge cases, security decisions, data invariants), not what
  the next line obviously does.
- Keep names clear and prefer small helpers over deep nesting; remove dead
  code, debug prints and commented-out blocks before opening a pull request.
- Every code review includes an optimization pass: check hot paths, repeated
  file reads, unnecessary full-table scans, redundant fetches and unbounded
  loops or memory growth.
- Security-sensitive code (auth, secrets, request parsing, subprocesses, SQL)
  needs a short comment explaining the trust boundary or validation invariant.

## Pull requests

1. Fork the repository and branch from `main`.
2. Keep the change focused on one bug or feature.
3. Run the local checks:
   - `python3 -m py_compile app.py auth.py store.py dns_service.py mcp_service.py tools/*.py`
   - extract the inline scripts from `index.html` and run `node --check` on each
4. Open a pull request describing what changed and why, and link the issue it
   addresses.

CI must pass before a pull request is merged. A maintainer reviews every pull
request; public `main` is protected and requires a pull request.

## Development notes

ARGUS uses Python's standard library and SQLite, with no build step. The example
Docker stacks live under `docker/`; runtime data belongs in `data/` and is never
committed. Do not commit `.env` files, SSH keys, databases or real router data.
