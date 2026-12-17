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

## Pull requests

1. Fork the repository and branch from `main`.
2. Keep the change focused on one bug or feature.
3. Run the local checks:
   - `python3 -m py_compile app.py store.py tools/*.py`
   - extract the inline scripts from `index.html` and run `node --check` on each
4. Open a pull request describing what changed and why, and link the issue it
   addresses.

CI must pass before a pull request is merged. A maintainer reviews every pull
request; public `main` is protected and requires a pull request.

## Development notes

ARGUS uses Python's standard library and SQLite, with no build step. The example
Docker stacks live under `docker/`; runtime data belongs in `data/` and is never
committed. Do not commit `.env` files, SSH keys, databases or real router data.
