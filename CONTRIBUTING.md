# Contributing

Thanks for improving **Evil Pinggy** (`evil-pinggy`). This project is maintained by Veyronn
Technologie and follows a small set of rules to keep the tool reliable for authorized engagements.

## Ground rules

- Use the project only on systems you own or are explicitly authorized to test.
- Contributions must not add persistence, evasion of EDR/compliance controls, credential theft
  automation, or features aimed at unauthorized use. The scope is tunnel lifecycle, shell session
  handling, payload templates for authorized engagements, staging, auditing and deployment.
- Be respectful in issues and reviews; assume good faith.

## Development setup

Requirements: Python 3.10+, OpenSSH client, OpenSSL. `uv` is optional.

```bash
make install          # uv venv + editable install with dev extras (uv or pip fallback)
make lint             # ruff check + ruff format --check
make test             # pytest (no network required)
make check            # lint + test
```

Without `make`:

```bash
uv venv --allow-existing .venv
uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/python -m pytest -q
```

## Quality gates

Every pull request must pass:

1. `ruff check .`
2. `ruff format --check .`
3. `pytest` on Python 3.10–3.13
4. Wheel build (`python -m build`)
5. Docker build

The test suite must stay network-free. Use `tests/helpers.py::FakeTarget` (a real `/bin/sh` or
`script` PTY bridged to a socket) and `tmp_path`; live Pinggy checks belong in `scripts/`:
`live_smoke.py`, `mcp_smoke.py`, `pivot_smoke.py` (survey, network tools, SOCKS5 pivot, report,
opsec) and `migrate_smoke.py` (free-tier keeper migration, twice).

## What to work on

- **Bugs:** include a failing test where practical and the exact symptom observed.
- **New payloads:** add a `Payload` entry in `src/evil_pinggy/payloads.py` with notes,
  cover it in `tests/test_payloads.py`, and update `README.md` + `docs/payloads.md`.
- **New MCP tools:** register with `@mcp.tool(annotations=_annotations(...))`, return structured
  data, write a docstring that explains limits and failure modes, add a test that the tool is
  exposed with the expected annotations, and document it in the README tool tables.
- **Session/tunnel changes:** keep listener sockets loopback-only, keep tokens redacted, preserve
  `0600`/`0700` permissions, and update `docs/architecture.md` and `docs/resilience.md`.
- **Channel migration/keeper changes (`channels.py`):** migration must keep the old tunnel on
  failure, serialize renewals with the channel lock, clean up the replacement tunnel on errors,
  preserve the TLS pipe-pump path (never pass an `SSLSocket` fd to a child process), and stay
  compatible with Windows/cmd wrapper semantics. `tests/test_channels.py` uses fake tunnels + the
  real keeper script against a real shell; `scripts/migrate_smoke.py` validates live free-tier
  migration through Pinggy.
- **Network/opsec tools (`recon.py`, `opsec.py`):** validate every target/port/name/URL before it
  reaches the target script, keep `env_keys` names-only, never echo secrets, and keep `opsec_check`
  recommendations actionable. Extend `tests/test_recon.py` and `tests/test_opsec.py`.
- **Store/audit changes (`stores.py`):** keep legacy sha256 entries verifiable, HMAC entries tied
  to `alg`, command-hash mode free of command text, and `opsec_check` aligned with new switches.
- **Pivot changes:** lane registration must stay token-authenticated, the SOCKS5 server and data
  listener must stay loopback-only, destination hosts must be validated, and relay lane failures
  must not break the proxy. Tests in `tests/test_pivots.py` launch the real relay script and
  exercise SOCKS5 end to end (TCP and TLS); keep that coverage when touching `pivots.py`.
- **Recon changes:** survey scripts must tolerate missing tools, never print environment values,
  and validate all scan targets/ports before generating target scripts. Update
  `docs/pivot-and-recon.md` and `tests/test_recon.py`.
- **Payload changes:** reconnect variants must stay single-line and loop cleanly; keep the
  catalog count, README summary, `docs/payloads.md` and `tests/test_payloads.py` in sync.
- **Docs:** corrections and troubleshooting reports are valuable even without code changes.

## Code style

- Python 3.10+ with `from __future__ import annotations`; strict typing where practical.
- Ruff line length 100; format with `ruff format`.
- English only for identifiers, comments, logs and documentation.
- Comments are sparse and keyword-style (`# fiscal-key checksum fallback`), explaining invariants
  or workarounds, not restating code.
- Prefer stdlib; new runtime dependencies need a justification in the PR (license, maintenance,
  weight) and an alternative considered.
- No secrets, tokens, real target hostnames or engagement data in tests, docs or commits.

## Commit and PR conventions

- Commit messages follow Conventional Commits (`feat(tunnels): …`, `fix(shells): …`,
  `docs: …`, `test: …`, `ci: …`).
- Branch names: `feat/<topic>`, `fix/<topic>`, `docs/<topic>`.
- Keep PRs focused; describe motivation, behavior changes, tests run and any opsec impact.
- Update `CHANGELOG.md` under an `Unreleased` heading for user-visible changes.
- Security issues go through [SECURITY.md](SECURITY.md), never public PRs.

## Release checklist (maintainers)

1. Update `pyproject.toml` and `src/evil_pinggy/__init__.py` versions.
2. Move `CHANGELOG.md` entries under the new version with today's date.
3. Run `make check`, `python -m build`, and `docker build`.
4. Run `scripts/live_smoke.py tcp`, `scripts/live_smoke.py tls`, `scripts/reconnect_smoke.py`,
   `scripts/mcp_smoke.py tcp`, `scripts/pivot_smoke.py` and `scripts/migrate_smoke.py`.
5. Tag `vX.Y.Z` and publish the GitHub release with the changelog section.
