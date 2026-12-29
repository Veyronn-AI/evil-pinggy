# Changelog

All notable changes to `pinggy-redteam-mcp` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-28

**Evil Pinggy** release: free-tier zero-downtime shell migration, network-level recon tools,
opsec hardening and full rebrand (44 tools, 44 payloads).

### Renamed

- Project/brand is now **Evil Pinggy**: distribution `evil-pinggy`, Python package `evil_pinggy`,
  CLI `evil-pinggy` (legacy `pinggy-redteam-mcp` console alias kept), MCP server name
  `evil-pinggy`, `/healthz` service `evil-pinggy`, Docker image `veyronn/evil-pinggy:2.0.0`.
- Default state directory is `~/.local/state/evil-pinggy`; `EVIL_PINGGY_STATE_DIR` is accepted with
  legacy `PINGGY_MCP_STATE_DIR` as alias. Environment variables remain `PINGGY_MCP_*` for
  compatibility.
- HTTP allowed hosts/origins include `evil-pinggy:*` alongside legacy `pinggy-redteam:*`.
- README, banner, docs, report title and audit error messages rebranded.

### Added — free-tier zero-downtime auto-renewal

- **Channel migration supervisor:** free-tier channels (`token` unset, `auto_renew=true`) run a
  per-channel watcher that, before Pinggy expiry, opens a **second tunnel** to the same listener,
  pushes the new endpoint through the live shell, waits for the new session and retires the old
  tunnel. Pro token channels keep in-place stable-endpoint renewal (`renewal_mode: "tunnel"`).
- **Persistent keeper daemon:** for POSIX + Python3 targets, `/tmp/.pgxkeeper_<channel>.py|json|pid`
  keeps one process across renewals. First migration uses `keeper_launch`; later renewals use
  `keeper_update` (atomic config swap; the keeper watches the config SHA-256 and rotates its shell
  connection). TLS endpoints are handled by pipe pumps (no `SSLSocket` fd passed to `/bin/sh`).
  Cwd is restored when a single session migrated.
- **Fallbacks:** without Python3, migration launches the best available `*_reconnect` payload
  (`socat`/`bash`/`ncat`/`nc`/`node`; TLS `socat`/`openssl`/`ncat`) detached. Windows sessions
  (`shell_hint` `powershell`/`cmd`) launch an encoded PowerShell reconnect via `Start-Process`.
- **No-session swap:** when nothing is connected, the channel swaps to the replacement tunnel.
- **Visibility & safety:** `renewal` object (`mode`, `migrated`, `methods`, `errors`,
  `cwd_restored`, `new_sessions`), `tunnel_history`, `renew_at`, `renew_due_in_seconds`,
  `renewal_mode`; per-channel renewal lock (`busy`), 30s watcher retry backoff, old tunnel kept on
  failure, replacement tunnel cleaned up on errors.
- `Tunnel.renew_deadline()` / `renew_due_in()` helpers; `ShellSession.shell_hint`.

### Added — network-level recon

- **`shell_network_info`:** structured interfaces/CIDRs (`ip -o addr` + `ifconfig` fallback),
  routes, default gateways, DNS servers, `/etc/hosts`, ARP/neighbors (`ip neigh`/`arp -an`),
  listening sockets and `suggested_scan_targets` (loopback/link-local excluded). No Python needed.
- **`shell_dns_resolve`:** target-side `getaddrinfo` for up to 64 validated names; ipv4/ipv6 or
  per-name errors.
- **`shell_http_probe`:** fetch up to 32 validated http/https URLs from the target; status, title,
  selected headers, final URL, redirect flag, body preview; self-signed TLS accepted.
- **`shell_port_scan` upgrades:** `grab_banners` + `banner_timeout_ms`; passive banner read plus
  HTTP `HEAD /` elicitation on common web ports; `service` labels from a 60+ port map; `hosts_up`
  / `hosts_up_count`.
- **`opsec_check`:** graded opsec self-check (pass/warn/fail/info) with recommendations covering
  permissions, audit keying, command audit mode, transcripts, HTTP exposure/auth, token env vs
  file, UID 0, channel renewal and tunnel health.

### Added — OPSEC hardening controls

- **Secret files:** `PINGGY_MCP_TOKEN_FILE`, `PINGGY_MCP_HTTP_TOKEN_FILE` (explicit tool args still
  win; unreadable/empty files are ignored).
- **Keyed audit chain:** `PINGGY_MCP_AUDIT_HMAC_KEY` switches new entries to HMAC-SHA256
  (`alg: hmac-sha256`); verification uses each entry's recorded algorithm and requires the key for
  keyed entries; legacy sha256 entries remain verifiable.
- **Command audit mode:** `PINGGY_MCP_AUDIT_COMMAND_MODE=hash` stores
  `sha256:<16> chars=<n>` instead of command text.
- **Transcript switch:** `PINGGY_MCP_TRANSCRIPTS=off` disables raw session transcript files;
  `shell_info` reports `transcript_enabled` and `transcript_path: null`.
- **Graceful shutdown:** SIGTERM/SIGINT handlers run cleanup in a dedicated thread (pivots →
  channels → stages → tunnels) then exit `128+signal`; MCP clients/Docker no longer leave
  orphaned ssh processes. Channel shutdown/renew audits and `pivots_stopped` reporting improved.

### Changed

- Tool surface grows from 40 to **44 tools** (adds `shell_network_info`, `shell_dns_resolve`,
  `shell_http_probe`, `opsec_check`).
- `reverse_shell_renew` now returns `renewal` details (`renewed`, `migrated`, `mode`, methods,
  errors) and runs migration for free-tier channels.
- `reverse_shell_status` exposes renewal mode/timing, `tunnel_history`, top-level `tunnel_id`.
- `pinggy_diagnostics` adds `server_name`, token-file flags, audit HMAC/command mode and transcript
  state.
- `shell_sessions` / `shell_info` include `shell_hint`; downloads/transcripts unchanged.
- Listener accept loops use a 0.5s socket timeout and `shutdown(SHUT_RDWR)` on stop for fast,
  reliable teardown.

### Fixed

- TLS keeper migration initially passed an `SSLSocket` file descriptor to `/bin/sh`, bypassing the
  TLS layer and dropping the new session; rewritten with socket↔child pipe pumps and verified live
  over TLS.
- Windows migration launcher now uses the cmd-bridged wrapper when `shell_hint == "cmd"` instead of
  sending PowerShell marker syntax to cmd.exe.
- Channel renewal no longer launches the replacement tunnel with conflicting tunnel-level
  auto-renew on free tier.
- Port scan parser accepts legacy two-element open-port records and new three-element banner
  records.
- Shutdown no longer waits 5s per listener (accept timeout), and SIGTERM cleanup actually runs
  instead of relying on a signal handler that asyncio swallowed.
- Keeper rotation delay (0.25s) avoids terminating the shell before the config-update marker
  returns.

### Security

- New `opsec` module with self-check tool and documented recommendations.
- Token files, HMAC audit chain, hash-only command audit and transcript-off mode reduce local
  secret exposure.
- Keeper config contains only endpoint host/port/tls (no token); pivot lane token remains per-pivot.
- Report/audit/transcript/state permissions remain `0600`/`0700`; `opsec_check` flags violations.

## [1.1.0] - 2026-12-28

Resilience, pivoting and AI post-exploitation release (40 tools, 44 payload variants).

### Added

- **Tunnel auto-renewal:** `auto_renew` (default on) reconnects before Pinggy's `expire in N
  minutes` notice; `renew_before_seconds` configurable (default 120s, 15–1800). New
  `tunnel_renew(tunnel_id, wait_seconds)` and `reverse_shell_renew(channel_id, wait_seconds)`
  tools force a fresh epoch and wait for the new `url_generation` / payloads.
- **Unlimited self-healing supervisor:** transient `ssh` spawn failures no longer stop a tunnel;
  the supervisor stays in `reconnecting`, tracks `consecutive_failures` and retries forever with
  backoff. `FileNotFoundError` and `auto_reconnect=false` still end in `error`.
- **Tunnel snapshot fields:** `auto_renew`, `renew_before_seconds`, `renew_at`,
  `consecutive_failures`; events `auto_renew`, `renew_requested`, `renew_requested` flag on
  `tunnel_exit`.
- **Session auto-resume:** `shell_execute`, `shell_run_script`, `shell_send_raw`, `shell_upload`
  and `shell_download` accept `auto_resume=true` (default). When the session closed and exactly
  one live target exists on the same channel, the call continues there and returns
  `resumed_from`; zero or multiple live sessions produce actionable errors.
  `ShellListener.successor_for` and `ChannelManager.find_live_session` back the feature.
- **Self-healing payloads (23 → 44 variants):**
  - New POSIX shells: `lua`, `node_tls`, `php_tls`, `ruby_tls`.
  - New `*_reconnect` loops: `bash_dev_tcp_reconnect`, `nc_mkfifo_reconnect`,
    `ncat_e_reconnect`, `busybox_nc_reconnect`, `telnet_mkfifo_reconnect`, `socat_reconnect`,
    `python3_reconnect`, `python2_reconnect`, `node_reconnect`, `python3_tls_reconnect`,
    `socat_tls_reconnect`, `ncat_tls_reconnect`, `openssl_tls_reconnect`,
    `powershell_reconnect`, `powershell_encoded_reconnect`, `powershell_tls_reconnect`,
    `powershell_tls_encoded_reconnect`.
  - Default TCP/TLS sets now include reconnect variants.
- **Post-exploitation survey:** `shell_survey` returns structured sections (POSIX: identity, os,
  host, network, listeners, processes, sudo, suid, capabilities, cron, docker, env variable names;
  PowerShell/cmd: identity, os, host, network, listeners, processes, privileges, AV, env names)
  and heuristic signals (`current_user_root`, `sudo_nopasswd`, `docker`, `suid_binaries`,
  `listening_services`).
- **Internal port scanning:** `shell_port_scan` validates targets (hostnames, IPs, CIDRs ≤ 256
  addresses) and ports (`22,80,8000-8100`, ≤ 2048 ports / 131,072 probes), runs a threaded
  Python3 connect scan on the target and returns partial results when the deadline is reached.
- **Reverse SOCKS5h pivot:** `pivot_start`, `pivot_status`, `pivot_list`, `pivot_stop`. A second
  Pinggy tunnel (TCP or TLS) carries token-authenticated relay lanes to a Python3 relay deployed
  on the target; the local `socks5h://127.0.0.1:<port>` proxy resolves DNS on the target, retries
  broken/dead lanes and bridges with byte counters.
- **Findings and engagement report:** `finding_add`, `finding_list`, `report_generate` with
  `findings.jsonl` (0600), severity grouping, channels/sessions/stages/loot tables, audit chain
  status and action counts; atomic Markdown report writing under loot.
- **Audit helpers:** `audit_action_counts()`; `ops_teardown` now reports `pivots_stopped`.
- **Docs:** `docs/resilience.md`, `docs/pivot-and-recon.md`, `llms.txt`, rewritten README and
  banner, expanded architecture/opsec/payloads/troubleshooting guides.
- **Live smoke:** `scripts/pivot_smoke.py` (survey, scan, pivot echo, findings, report, audit) and
  `make smoke-pivot`.
- **Tests:** pivot relay end-to-end (TCP + TLS lanes, wrong-token rejection, refused target, dead
  lane recovery, deploy script syntax), survey/scan execution on a real shell, reporting, audit
  action counts, tunnel auto-renew/retry/generation, session successor/auto-resume.

### Changed

- `shell_survey`, `shell_port_scan`, `shell_execute`, `shell_run_script`, `shell_send_raw`,
  `shell_upload`, `shell_download` accept `auto_resume` (default `true`).
- `tunnel_start` and `reverse_shell_start` accept `auto_renew=true` and `renew_before_seconds=120`.
- `tunnel_stop_all` / `ops_teardown` count only tunnels actually stopped; `ops_teardown` stops
  pivots first.
- `diagnostics` reports `active_pivots`.
- Tool surface grows from 29 to 40 tools; payload catalog from 23 to 44 variants.
- Package keywords expanded for discoverability; version bumped to 1.1.0; compose/Makefile image
  tag updated.

### Security

- Pivot lanes authenticate with a per-pivot random token; invalid handshakes are rejected and
  counted. SOCKS hosts containing whitespace or control characters are rejected.
- Pivot SOCKS5 proxy and data listener bind `127.0.0.1` only; `deploy_script` is treated as
  credential material in docs.
- Findings, reports and audit artifacts are written `0600`; report writes are atomic.
- Port scan targets/ports and SOCKS destinations are strictly validated before reaching the target.

## [1.0.0] - 2026-12-28

First public release, built and maintained by **Veyronn Technologie**.

### Added

- **MCP tool surface (29 tools):** diagnostics, generic tunnels, reverse-shell channels, sessions,
  staging, loot, audit and emergency teardown, each with a title and safety annotations
  (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`).
- **`shell_run_script`:** run multi-line POSIX, PowerShell or cmd scripts through an encoded
  single-line wrapper (`base64`/`/bin/sh` or PowerShell `-EncodedCommand`).
- **Long-poll reads:** `shell_read(wait_seconds=...)` blocks until new bytes pass the offset.
- **Loot and audit tools:** `loot_list`, `audit_tail` and `audit_verify`.
- **Hash-chained audit log:** each `audit.jsonl` entry carries `seq`, `prev` and `hash`; the chain
  continues across restarts and tampering is detected at the first broken line.
- **Expanded payload catalog (23 variants):** added `bash_readline`, `python2`, `node`,
  `telnet_mkfifo`, `openssl_tls` and `powershell_tls_encoded`; TLS defaults now include the
  encoded PowerShell and OpenSSL fallbacks.
- **HTTP gateway hardening:** optional bearer-token auth via `PINGGY_MCP_HTTP_TOKEN`,
  unauthenticated `/healthz` liveness endpoint, and documented `PINGGY_MCP_ALLOWED_ORIGINS`.
- **CLI flags:** `--version` and `--diagnose` (JSON prerequisite report, exit 0/1).
- **Docker deployment:** compose file with read-only root filesystem, `cap_drop`, `tmpfs`,
  loopback-only published port, non-root user and healthcheck.
- **Documentation:** rewritten README, banner, architecture/opsec/payloads/troubleshooting docs,
  contributing guide, security policy, changelog, Makefile, editorconfig and GitHub Actions CI.

### Changed

- `stage_list` now reports the public staging URL after a stage is started.
- Staging hits use `X-Forwarded-For` / `X-Real-IP` when Pinggy forwards the client address.
- Download writes are atomic (temp file + `chmod 0600` + `os.replace`), and remote stat failures
  surface a clear error instead of a parse failure.
- PowerShell marker wrapper resets `$LASTEXITCODE`, captures `$?` and reports native exit codes
  when available; cmd sessions bridge PowerShell through `-EncodedCommand`.
- TLS handshakes run in per-connection threads with a 12-second timeout, so slow clients cannot
  stall the listener accept loop.
- `tunnel_stop_all` and `ops_teardown` report the number of tunnels actually stopped.
- `shell_execute` fails fast with a clear busy error when another command holds the session.

### Fixed

- Tunnel manager now stops and unregisters tunnels that fail to start, including the error cause
  in the raised message.
- `wait_for_endpoint` polls until a valid endpoint for the tunnel kind appears (or the tunnel
  errors/times out) instead of returning `null` after the first unrelated URL.
- `stage_file_start` waits for an `https://` URL rather than failing on an `http://`-only epoch.
- A staging request no longer consumes a `max_downloads` slot if the source file cannot be opened;
  `HEAD` never consumes a slot.
- Upload and download reject invalid `shell` values instead of silently falling back to PowerShell.
- Upload size verification checks the command exit code before parsing output.
- URL history is bounded (64 entries) to avoid unbounded growth on long-lived tunnels.
- Listener shutdown races no longer register sessions after `stop()`.
- Uncaught `OSError` during staged transfers no longer produces handler tracebacks.

### Security

- Listener and staging servers bind `127.0.0.1` only; Pinggy is the sole ingress.
- Bearer-token comparison uses `hmac.compare_digest`; DNS-rebinding protection remains enabled.
- Tokens are redacted from tunnel events, logs of sanitized commands and audit entries.
- Path resolution rejects NUL bytes; uploads/downloads keep strict size caps and mode `0600`.
