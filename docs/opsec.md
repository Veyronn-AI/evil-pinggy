# Operational security

This project is a red-team tool. Use it only on systems you own or are explicitly authorized to
test, within the scope and rules of engagement agreed with the client.

## Exposure model

| Surface | Binding | Reachable from |
| --- | --- | --- |
| Reverse-shell listener | `127.0.0.1:<ephemeral or pinned>` | Local host and the Pinggy tunnel only |
| Pivot SOCKS5h proxy | `127.0.0.1:<ephemeral or pinned>` | Local tools on the MCP host only |
| Pivot data listener | `127.0.0.1:<ephemeral>` | Local host and the pivot Pinggy tunnel (token-authenticated lanes) |
| Staging HTTP server | `127.0.0.1:<ephemeral>` | Local host and the Pinggy HTTP tunnel only |
| MCP stdio | process pipes | Parent process only |
| MCP Streamable HTTP | `PINGGY_MCP_HOST:PINGGY_MCP_PORT` (default `127.0.0.1:8799`) | Whoever can route to the bind address |

Nothing listens on LAN interfaces by design. When you run the HTTP transport, bind it to
`127.0.0.1` for local clients or keep it on a private compose network; set
`PINGGY_MCP_HTTP_TOKEN` and/or terminate TLS in front of it when traffic leaves the host.

### Public tunnel exposure

- **TCP transport:** the public endpoint is a raw TCP listener at Pinggy. Anyone who learns the
  host/port can connect to your listener and land in the session list. Use Pinggy's IP allowlist
  (`ip_whitelist=["203.0.113.10"]`) when you know the target's egress IPs. Treat unexpected
  sessions as hostile and inspect `peer` in `shell_sessions`, then `shell_disconnect` them.
- **TLS transport:** same reachability, but the first bytes must be a TLS handshake. Handshake
  failures are dropped; valid clients complete the handshake without certificate verification.
  TLS is not client authentication — the allowlist or endpoint secrecy is.
- **HTTP staging:** the URL contains a 192-bit secret path. Only that path returns the file; every
  other path is `404`. Use `max_downloads=1` for one-shot payloads. Hits are audited with the best
  available peer information (`X-Forwarded-For` from Pinggy when present).
- **Free endpoints rotate.** The host/port is not stable across reconnects, renewals or after
  ~60 minutes. Old payloads stop reaching the listener; `reverse_shell_status` reports
  `endpoint_rotated=true`. A `*_reconnect` payload keeps dialing the old endpoint, so use a
  Pinggy Pro reserved port/domain when the shell must survive renewals unattended.
- **Pivot tunnel.** `pivot_start` opens a second Pinggy tunnel for the SOCKS5 data plane. Lanes
  must present a per-pivot random token (`PGXPIVOT 1 <token>`); invalid handshakes are rejected
  and counted in `rejected_lanes`. A leaked token plus the public host:port would let an outsider
  consume lanes, so treat `deploy_script` like a credential and stop pivots when done.
- **Pivot relay on the target.** The relay script lives at `/tmp/.pgxpivot_<id>.py` and runs as a
  detached Python3 process. It is not persistence and does not survive a reboot; kill it
  target-side (`pkill -f pgxpivot_`) during cleanup. Use `/tmp` or another writable path with care
  on targets where `/tmp` is monitored.
- **Reconnect payloads are target-side loops.** They keep dialing the same host:port every 2–3
  seconds. Plan how you will terminate them (kill patterns, reboot, shell command) before
  delivering one, and do not deliver them where repeated egress would violate the rules of
  engagement.

### What Pinggy can see

- Tunnel metadata and, for `transport="tcp"`, the cleartext bytes at its edge. Use
  `transport="tls"` (payloads with TLS support) when the target↔edge segment must be encrypted;
  TLS terminates in your listener, so Pinggy forwards ciphertext.
- Pinggy Pro tokens are sent as the SSH username, exactly like the official Pinggy SSH client.
  They are visible in the local process list (`ps`) for the tunnel's lifetime and are redacted from
  tunnel logs and audit events. Prefer short-lived tokens, load them from a `0600` file via
  `PINGGY_MCP_TOKEN_FILE` instead of `PINGGY_MCP_TOKEN`, and revoke them after the engagement.
- Target-side migration/pivot artifacts: free-tier channel migration places a keeper at
  `/tmp/.pgxkeeper_<channel_id>.{py,json,pid}` (config contains only endpoint host/port/tls, no
  token); pivot auto-deploy places `/tmp/.pgxpivot_<id>.py` (contains the per-pivot lane token).
  Treat them as engagement artifacts to remove during cleanup.

## Local artifacts

State lives in `$EVIL_PINGGY_STATE_DIR` (alias `PINGGY_MCP_STATE_DIR`; default
`~/.local/state/evil-pinggy`):

```text
state/                0700
├── audit.jsonl       0600  hash/HMAC-chained privileged-action trail
├── findings.jsonl    0600  validated findings from finding_add (may contain evidence)
├── known_hosts              isolated Pinggy host keys
├── certs/            0700
│   ├── listener.crt  0600  self-signed cert (RSA-2048, 90 days)
│   └── listener.key  0600  private key
├── tunnels/          0700
│   └── <tunnel>.log  0600  raw SSH tunnel output (tokens redacted from events, not raw stderr)
├── sessions/              raw target transcripts (created 0700/0600 unless TRANSCRIPTS=off)
└── loot/             0700  uploads, downloads and generated reports
```

### Hardening switches

| Control | Env var | Effect |
| --- | --- | --- |
| Token files | `PINGGY_MCP_TOKEN_FILE`, `PINGGY_MCP_HTTP_TOKEN_FILE` | Secrets stay out of env/process inspection and client configs; explicit tool args still win |
| Keyed audit chain | `PINGGY_MCP_AUDIT_HMAC_KEY` | New audit entries use HMAC-SHA256 (`alg: hmac-sha256`); verification requires the same key |
| Command audit mode | `PINGGY_MCP_AUDIT_COMMAND_MODE=hash` | `shell_execute` records `sha256:<16> chars=<n>` instead of command text |
| Disable transcripts | `PINGGY_MCP_TRANSCRIPTS=off` | No `sessions/<id>.raw` files; `info.transcript_enabled=false`, `transcript_path=null` |
| Self-check | `opsec_check()` | Graded pass/warn/fail/info checks with concrete recommendations |

`opsec_check()` covers state/artifact permissions, audit chain integrity and keying, command audit
mode, transcript mode, HTTP transport exposure/auth, token env vs file, UID 0, channel auto-renew
and tunnel error/reconnect states. `ok=true` means no `fail` and no `warn`.

- **Findings and reports are sensitive.** Evidence fields and generated Markdown may contain
  command output, hashes, paths, credentials or internal hostnames. They are written with mode
  `0600` (mode `0700` parent) and are part of the engagement data to archive or delete.
- **Survey output is stored in transcripts.** `shell_survey`, `shell_port_scan`, `pivot_start`
  deploy commands and recon runs go through the shell, so their output is recorded in the session
  transcript and relevant metadata is written to the audit trail. `env_keys` collects variable
  names only, never values.

- **Session transcripts are raw.** They capture everything the target sent, including command
  output, echoed commands and any secrets. Treat the state directory as sensitive engagement data
  and remove it at the end of the engagement.
- **Audit chain.** Every privileged action is appended with `seq`, `prev` and `hash`. Edits,
  deletions or reordering inside the file break `audit_verify()`. The chain is tamper-evident, not
  tamper-proof: anyone with write access can recompute the whole chain. For stronger guarantees,
  export `head_hash` from `audit_verify()` to an external system after each engagement milestone.
- **Certs.** The listener certificate is self-signed and regenerated only if missing. Rotate it by
  deleting `certs/listener.crt` and `certs/listener.key` while no TLS channel is active.

## OPSEC checklist per engagement

1. Prefer a dedicated state directory per client (`EVIL_PINGGY_STATE_DIR=$PWD/state/<client>`),
   created with `0700`; run `opsec_check()` at start and after hardening changes.
2. Use `PINGGY_MCP_TOKEN_FILE` / `PINGGY_MCP_HTTP_TOKEN_FILE` (mode `0600`, mounted secret)
   instead of env tokens when possible; set `PINGGY_MCP_AUDIT_HMAC_KEY` and
   `PINGGY_MCP_AUDIT_COMMAND_MODE=hash`, and disable transcripts (`PINGGY_MCP_TRANSCRIPTS=off`)
   when raw session data is not required.
3. Run `pinggy_diagnostics()` or `--diagnose` before the first tunnel to confirm `ssh`, OpenSSL and
   outbound `443` reachability.
4. Prefer `transport="tls"` with TLS-capable payloads when the network path is untrusted.
5. Set `ip_whitelist` on the tunnel when target egress IPs are known. Keep `auto_renew=true`;
   on free tier the keeper migration carries the shell across rotation.
6. Keep the default `max_output_chars` for routine commands; pull large data with `shell_download`
   (atomic `0600` write, SHA-256).
7. Use `stage_file_start(..., max_downloads=1)` for one-shot payloads; stop stages as soon as the
   download is confirmed (`stage_list` shows hits).
8. Background long jobs and poll with `shell_read(wait_seconds=...)` instead of holding one
   `shell_execute` call open.
9. Use `shell_survey` → `shell_network_info` → `shell_port_scan`/`shell_dns_resolve`/
   `shell_http_probe` → `pivot_start`; stop pivots as soon as you finish (`pivot_stop`) and clean
   relay processes on the target (`pkill -f pgxpivot_`).
10. Record only validated issues with `finding_add`; keep evidence concise and redact secrets that
    do not belong in the report. Generate the report with `report_generate(...)` (audited).
11. On completion: `ops_teardown()` → `reverse_shell_list()` / `pivot_list()` / `stage_list()` /
    `tunnel_list(include_stopped=false)` to confirm nothing is running → remove target artifacts
    (`pkill -f pgxkeeper_`, `pkill -f pgxpivot_`) → `audit_verify()` → `opsec_check()` →
    archive or delete the state directory per your data-retention agreement.
12. Revoke Pinggy Pro tokens and any staged payload URLs you no longer need.

## Failure modes to know

- **Single writer:** state (audit chain, tunnel logs, sessions, loot) assumes one MCP server
  process per state directory. Do not mount the same state directory into two running servers.
- **Hard kill:** if the MCP process is killed with `SIGKILL`, in-memory state is lost and detached
  `ssh` child processes may survive as orphans until keepalive expires (`ServerAliveInterval=15`
  × `ServerAliveCountMax=3` ≈ 45 seconds). Prefer `ops_teardown()` or a normal client shutdown,
  which terminates process groups.
- **Endpoint rotation:** after rotation old payloads fail silently from the target's perspective
  (connection refused or closed). Always regenerate payloads from the current status before
  assuming the target cannot connect. Auto-renewal on free tier triggers the same rotation; with
  a Pro reserved endpoint the host:port is reused.
- **Auto-resume guessing:** when a closed session has exactly one live successor on the same
  channel, session tools continue there. If the channel carries multiple targets, auto-resume
  refuses and lists candidates; never rely on auto-resume as target attribution.
- **Residual target processes:** reconnect payloads, keeper daemons (`pgxkeeper_<channel>`) and
  pivot relays (`pgxpivot_<id>`) are ordinary target processes. `ops_teardown` stops the MCP side
  only; remove target-side artifacts as part of engagement cleanup. If the initial payload was a
  `*_reconnect` loop and a keeper later took over, that original loop keeps retrying the retired
  endpoint until killed.
- **Keeper trust:** the keeper config holds only the endpoint host/port/tls flag (no token). The
  keeper process runs `/bin/sh` without a PTY; it is not persistence and dies on reboot. A stale
  PID file with a reused PID could make migration believe a keeper exists; the migration fails
  safely with `migration_failed` and keeps the old tunnel when alive.
- **Unattended sessions:** the listener keeps accepting after a target disconnects. Monitor
  `connections_total` and `shell_sessions` if the endpoint is exposed for long periods.
- **Transcript growth:** sessions are retained up to 64 per listener and each has a 48 MiB ring
  buffer; long-running listeners with chatty shells consume memory. Stop and recreate channels
  between engagement phases.

## Docker hardening

The included [`docker-compose.yml`](../docker-compose.yml) runs the server as UID 1000 with:

- read-only root filesystem and a `tmpfs` for `/tmp`;
- `cap_drop: ALL` and `no-new-privileges`;
- `init: true` for signal forwarding and zombie reaping;
- port `8799` published on `127.0.0.1` only;
- named volume for `/state` (must be writable by UID 1000);
- `/healthz` healthcheck.

For sidecar deployments inside an agent compose network, do not publish the port to the host and
set `PINGGY_MCP_ALLOWED_HOSTS` to the service DNS names in use. Bearer auth (`PINGGY_MCP_HTTP_TOKEN`
or `_FILE`) is still recommended. The compose file preconfigures `evil-pinggy` hosts and keeps the
legacy `pinggy-redteam` names for compatibility; mount secret files under `/run/secrets`.

## Legal

This tool is provided under the MIT License with no warranty. Authorization to test must come
from the system owner; written scope, rules of engagement and data-handling terms are the
operator's responsibility.
