# Troubleshooting

Start with `.venv/bin/evil-pinggy --diagnose` (or the `pinggy_diagnostics` tool). It checks
the local prerequisites without opening a tunnel. `opsec_check()` covers local hardening gaps.

## Reading `--diagnose` output

| Field | Healthy value | What it means |
| --- | --- | --- |
| `ok` | `true` | `ssh` found, outbound `free.pinggy.io:443` reachable, state writable |
| `ssh_path` / `ssh_version` | `/usr/bin/ssh`, `OpenSSH_…` | OpenSSH client availability |
| `openssl_path` / `openssl_version` | `/usr/bin/openssl` | Required for TLS listeners |
| `outbound_pinggy_443` / `outbound_peer` | `true`, `<ip>:443` | TCP connectivity to Pinggy |
| `outbound_error` | `null` | Reason connectivity failed |
| `state_dir` / `state_writable` | path, `true` | State path permissions and disk access |
| `active_tunnels` / `active_channels` / `active_stages` | counters | Current in-process resources |
| `default_token_configured` | `true`/`false` | `PINGGY_MCP_TOKEN` present |
| `http_auth_token_configured` | `true`/`false` | `PINGGY_MCP_HTTP_TOKEN` present |

Exit codes: `0` healthy, `1` degraded (still prints the JSON report).

## Tunnels

### `tunnel failed to start: …`

- **Cause:** outbound TCP/443 blocked by firewall/proxy, DNS failure, `ssh` missing, or Pinggy
  rejecting the token.
- **Fix:** run diagnostics; allow egress to `free.pinggy.io:443` and `pro.pinggy.io:443`. Inspect
  what Pinggy printed with `tunnel_logs(tunnel_id, lines=120)` or the `recent_lines` / `events`
  fields of `tunnel_status`. Common Pinggy errors are captured as `server_error` events.

### Tunnel state stays `starting` / `reconnecting`

- **Cause:** SSH is retrying with exponential backoff (1s → 30s) after a drop, or the endpoint
  has not been printed yet.
- **Fix:** poll `tunnel_status`. `url_history` and `reconnect_count` show previous epochs.
  `expires_at` is set when Pinggy prints its `expire in N minutes` banner.

### Tunnel stays `reconnecting` or events show `spawn_failed`

- **Cause:** the supervisor is retrying forever (as designed) after transient egress failures or
  spawn errors. `consecutive_failures` in `tunnel_status` counts failures since the last
  successful spawn.
- **Fix:** restore network/DNS/egress to `free.pinggy.io:443`; no restart is needed. Check
  `events` for `spawn_failed` details and `tunnel_logs` for Pinggy output. A missing `ssh`
  binary (`FileNotFoundError`) is treated as permanent and ends in state `error`.

### `endpoint_rotated: true`

- **Cause:** free tunnel reconnected (network drop, ~60 minute expiry or auto-renewal). The
  listener kept running, but the public host/port changed.
- **Fix:** call `reverse_shell_status(channel_id)`; deliver a fresh payload from
  `reverse_shell_payloads(channel_id)`. The old payload cannot reach the listener. For long
  engagements use a Pinggy Pro token with a reserved port/domain. With a reserved endpoint the
  host/port is reused and `*_reconnect` shells return by themselves.

### `tunnel_renew` / `reverse_shell_renew` returned `renewed: false`

- **Cause:** the wait window (`wait_seconds`) expired before Pinggy published the new endpoint,
  or the tunnel was not running (`signal_sent: false` in the `tunnel_renew` audit entry).
- **Fix:** poll `tunnel_status`; the renewal is still in progress if the process was signalled.
  Increase `wait_seconds` (up to 120). Auto-renewal uses the same path automatically.

### `auto_renew` never fires

- **Cause:** Pinggy did not print an `expire in N minutes` notice (common with Pro tunnels), so
  there is no expiry timer. `renew_at` is `null` in `tunnel_status`.
- **Fix:** drops are still retried forever by `auto_reconnect`, and `tunnel_renew` works on
  demand. For scheduled renewal call `tunnel_renew` yourself.

### SSH process survives after the MCP server dies

- **Cause:** hard kill (`SIGKILL`) prevents cleanup; SSH keepalives take up to ~45 seconds to
  expire.
- **Fix:** use `ops_teardown` or a clean MCP client shutdown, which terminates tunnel process
  groups.

## Zero-downtime migration (free tier)

### `renewal.mode: "migration_failed"`

- **Cause:** the replacement tunnel started but the target did not reconnect in time. Typical
  causes: no usable tool on target (needs `python3`, else `socat`/`bash`/`ncat`/`nc`/`node`;
  TLS fallback needs `socat`/`openssl`/`ncat`), `/tmp` not writable, egress to the new endpoint
  blocked, or the session was busy during the probe/launcher.
- **Fix:** inspect `renewal.errors` and `methods`; retry `reverse_shell_renew` when the session is
  idle; ensure `python3 --version` works on target; check `pivot`/`tunnel_logs`. The old tunnel is
  kept when still alive, and the watcher retries automatically after 30s.

### `renewal.mode: "failed"`

- **Cause:** the replacement tunnel failed to start or publish an endpoint (Pinggy hiccup, egress,
  rate limit).
- **Fix:** inspect `renewal.errors` / tunnel logs; the old tunnel is untouched. Retry later.

### `renewal.mode: "busy"`

- **Cause:** another renewal (manual or automatic) is in progress for this channel.
- **Fix:** wait and retry; the lock prevents overlapping migrations.

### Migration succeeded but old payload/loop keeps connecting

- **Cause:** the initial payload was a `*_reconnect` loop. Keeper migration launches/updates its
  own keeper; the original loop still retries the retired endpoint.
- **Fix:** kill the old loop target-side or start with a non-loop payload when relying on keeper
  migration.

### Keeper not detected (`keeper_launch` every renewal)

- **Cause:** `/tmp/.pgxkeeper_<channel>.pid` missing/stale, `kill -0` failed, or the keeper died
  (e.g., no python3, `/tmp` noexec, killed).
- **Fix:** check `pgrep -af pgxkeeper_` on target, verify python3 works and `/tmp` is writable;
  if needed remove stale `/tmp/.pgxkeeper_*` files and renew again.

### `endpoint_rotated: true` after renewal but shell did not move

- **Cause:** migration failed or channel has a Pro token and renewed in place (`mode:
  "tunnel_renew"`); sessions die with the old epoch unless a `*_reconnect` payload returns.
- **Fix:** for free tier check `renewal.errors`; for Pro deliver reconnect payloads. `renewal_mode`
  in `reverse_shell_status` shows `migration` vs `tunnel`.

### How to test migration without waiting 58 minutes

- Call `reverse_shell_renew(channel_id)`. It runs the exact same migration path (`trigger="manual"`).
- In tests/smoke scripts, set the tunnel expiry into the past (`_expires_at`) to trigger the
  watcher immediately — see `scripts/migrate_smoke.py`.

## Network tools

### `shell_network_info` returns empty interfaces

- **Cause:** target lacks `ip` and `ifconfig`, or output format is unexpected.
- **Fix:** check `sections_found`; raw output is in the session transcript. `shell_survey` shows
  raw network commands. `shell_execute(session_id, "cat /proc/net/route")` is a fallback.

### `shell_dns_resolve` all names unresolved

- **Cause:** internal DNS only reachable via a specific resolver, target has no DNS, or name truly
  doesn't exist from the target's view.
- **Fix:** compare from the target with `shell_execute("cat /etc/resolv.conf")`; check the error
  strings per name (`Temporary failure in name resolution` vs `Name or service not known`).

### `shell_http_probe` errors

- **Cause:** target cannot route to host, service is not HTTP(S), TLS handshake issue, or timeout
  too low.
- **Fix:** raise `per_request_timeout_ms` (max 30000), confirm port with `shell_port_scan` banner,
  use `http://` vs `https://` correctly. Self-signed certs are already accepted.

### `shell_port_scan` banners empty

- **Cause:** service sends nothing until client speaks, or port is not in the HTTP elicitation list.
- **Fix:** banner is best-effort; `service` label still applies. Use `pivot_start` + Nmap/banner
  tools for deep fingerprinting.

## OPSEC and secrets

- **`opsec_check` fails `http_exposure`:** binding beyond loopback without bearer auth. Bind
  `127.0.0.1`, restrict network, or set `PINGGY_MCP_HTTP_TOKEN_FILE`/`PINGGY_MCP_HTTP_TOKEN`.
- **`opsec_check` warns `audit_chain` unkeyed:** set `PINGGY_MCP_AUDIT_HMAC_KEY`; verification of
  keyed entries requires the same key (without it `audit_verify` reports the missing key).
- **`opsec_check` warns `transcripts`:** set `PINGGY_MCP_TRANSCRIPTS=off` if raw transcripts are
  not needed; `shell_info` then reports `transcript_path: null`.
- **`opsec_check` warns `pinggy_token`:** move the token from `PINGGY_MCP_TOKEN` to
  `PINGGY_MCP_TOKEN_FILE` (mode `0600`) and unset the env var.
- **`audit_command_mode=hash`:** executed commands appear as `sha256:… chars=N` in `audit.jsonl`;
  searches for command text won't match — expected.
- **Token file ignored:** `_resolve_token` order is explicit arg → `PINGGY_MCP_TOKEN` →
  `PINGGY_MCP_TOKEN_FILE`; unreadable/empty files are treated as unset. Check `--diagnose`
  (`token_file_configured`, `default_token_configured`).

## Reverse shells and sessions

### `shell_wait` returns `connected: false`

- **Cause:** target never reached the listener.
- **Fix, in order:**
  1. Confirm the payload uses the **current** endpoint (`reverse_shell_status` → `endpoint`).
  2. Confirm target egress to the public host/port is allowed (many networks allow 443 only —
     use `transport="tls"` so the public port is 443).
  3. Match the transport: a TLS channel needs a TLS payload (`python3_tls`, `socat_tls`,
     `ncat_tls`, `openssl_tls`, `powershell_tls`, `powershell_tls_encoded`); TCP payloads cannot
     complete the TLS handshake.
  4. Check `tunnel_status` — is the tunnel `active`?

### `session … is busy running another command`

- **Cause:** another `shell_execute`/`shell_run_script`/upload chunk is using the session.
- **Fix:** wait for the long command to finish, or background long jobs on the target
  (`nohup … >/tmp/out 2>&1 &`) and poll with `shell_read(wait_seconds=…)`.

### `timed_out: true` with partial output

- **Cause:** command exceeded `timeout_seconds` (max 1800).
- **Fix:** partial output is returned, and late output stays in the ring buffer; read it with
  `shell_read(session_id, offset=end_offset, wait_seconds=…)`. For long jobs prefer backgrounding
  + polling.

### `exit_code: null` on PowerShell or cmd

- **Cause:** PowerShell only reports an approximation of the last native exit code / cmdlet
  failure; cmd cannot capture `%ERRORLEVEL%` through the marker wrapper.
- **Fix:** prefer `shell="powershell"` and explicit checks in the command
  (`…; if ($LASTEXITCODE -ne 0) { throw "failed" }`), or inspect output directly.

### `remote host has no usable base64 decoder`

- **Cause:** `shell_upload`, `shell_download` and `shell_run_script` (POSIX) probe for `base64 -d`,
  `base64 -D` and `openssl base64 -d -A`; the target has none.
- **Fix:** use a target with coreutils `base64` or OpenSSL; plain `shell_execute` still works for
  commands that do not require base64.

### `session_closed: true`

- **Cause:** the target disconnected or the command replaced/exited the shell (`exit`, `exec`,
  invalid interpreter path).
- **Fix:** deliver a fresh payload to the listener; it stays up and will accept a new connection.
  `shell_sessions` still lists the closed session and its transcript path.

### `unknown session_id` / `unknown channel_id`

- **Cause:** IDs are minted per process and kept in memory. Restarting the MCP server discards
  channels, listeners, tunnels and sessions (files under the state directory remain).
- **Fix:** start a new channel.

### `session … is closed and no reconnected target is alive on its channel`

- **Cause:** the target disconnected and nothing reconnected by the time a session tool resolved
  the old ID with `auto_resume=true`. A free-tier endpoint rotation also prevents
  `*_reconnect` payloads from reaching the listener.
- **Fix:** wait for the reconnect (`shell_wait`), deliver a fresh `*_reconnect` payload from the
  current endpoint, or use a Pro reserved port/domain so loops can return after rotation.

### `multiple live sessions exist; pick one explicitly with shell_sessions`

- **Cause:** auto-resume found more than one alive session on the channel and refused to guess.
- **Fix:** pick the `session_id` from `shell_sessions` and call the tool with it, or pass
  `auto_resume=false` to fail strictly on the original session.

### `resumed_from` appears in a result

- **Cause:** the requested session was closed and the tool continued on the unique reconnected
  session of the same channel.
- **Fix:** none needed; this is the auto-resume feature confirming where the call ran. If the
  channel carries multiple targets, auto-resume will refuse instead of guessing.

## Survey, scan and pivot

### `survey returned no sections (exit_code=…)`

- **Cause:** the shell is not a POSIX shell for the default `shell="posix"`, output was clipped,
  or the script failed before printing markers.
- **Fix:** pass `shell="powershell"` (or `"cmd"`) for Windows sessions; raise `timeout_seconds`
  (max 300); inspect the reported output tail. The survey script tolerates missing tools, so a
  minimal shell still yields at least `identity`/`os`/`host`.

### `survey timed out before returning sections`

- **Cause:** `timeout_seconds` elapsed before the script finished (slow `find /` or huge process
  table).
- **Fix:** raise `timeout_seconds` (up to 300). If the target shell stayed busy, wait for the
  command to end or reconnect.

### `port scan could not run on the target: python3 not found`

- **Cause:** neither `python3` nor `python` exists on the target (the scan runs a Python worker
  pool on the target).
- **Fix:** use a host with Python, or start `pivot_start` and run your scanner through the SOCKS5
  proxy. `shell_execute` remains available for manual shell probes.

### `port scan` finishes with `deadline_reached: true`

- **Cause:** the internal deadline (`timeout_seconds - 4`) was hit; the script stops probing and
  returns partial results.
- **Fix:** narrow `targets`/`ports`, raise `timeout_seconds` (max 600) or lower
  `connect_timeout_ms` (min 50). Open ports found so far are still returned.

### `pivot_start` raises `pivot relay did not call back`

- **Cause:** the relay never connected to the pivot tunnel: no `python3`, target egress blocked
  to the second tunnel, the shell wrapper could not write `/tmp` or run `setsid`/`nohup`, or
  `deploy_wait_seconds` was too short.
- **Fix:** retry with `auto_deploy=false` and run `deploy_script` via `shell_run_script` yourself
  to see stderr on the target; verify `python3 --version`; allow egress to the returned
  `public_endpoint`; raise `deploy_wait_seconds` (max 60).

### SOCKS5 request through the pivot fails immediately

- **Cause:** target relay dial failed (`stats.last_error`), no idle lane was ready, or the
  destination rejected the connection.
- **Fix:** `pivot_status` → `stats.lanes_ready`, `stats.last_error`, `stats.rejected_lanes`. The
  target resolves DNS (SOCKS5h), so an internal hostname unknown to the target will fail even if
  it resolves on your machine. Check that an outbound connection from the target to the second
  tunnel is allowed (TLS transport uses port 443).

### Pivot lanes disappear or keep reconnecting

- **Cause:** idle lanes can be dropped by NAT/Pinggy; the relay reconnects automatically every
  ~1–2 seconds.
- **Fix:** usually self-healing. Verify the relay process is alive on the target
  (`pgrep -af pgxpivot_`) and that `pivot_status` shows `lane_connections` growing. Idle dead
  lanes are discarded by the proxy before use.

### Pivot marked `deployed: false` with `deploy_script`

- **Cause:** `auto_deploy=false` was requested.
- **Fix:** execute `deploy_script` on the target through `shell_run_script(session_id,
  deploy_script)`; wait for `pivot_status(...).lanes_ready > 0`. The script contains the pivot
  token — treat it as a secret.

## Findings and report

- **`finding_add` rejects severity:** allowed values are `critical`, `high`, `medium`, `low`,
  `info`. Empty titles are rejected.
- **`report_generate` shows no findings:** findings are stored in
  `<state>/findings.jsonl`; check that `PINGGY_MCP_STATE_DIR` is the same for both calls.
- **Report path:** relative `local_path` values resolve under `<state>/loot`; reports are written
  atomically with mode `0600` and listed by `loot_list`.
- **Audit shows `BROKEN at line N`:** the audit trail was edited, truncated or partially written
  (crash). `verify_audit_chain`/`audit_verify` report `broken_at_line` and `reason`; restore from
  backup or treat entries after the break as untrusted.

### Output is noisy or contains `PS C:\…>`

- **Cause:** PowerShell payload loops append a prompt after each command; PTY shells echo the
  command line.
- **Fix:** `shell_execute` strips the first echoed line and stops at the marker. If your prompt or
  shell wrapper leaks characters, read exact bytes with `shell_read` using the returned offsets.

## File transfer

- **`local file not found`:** relative local paths resolve under `<state>/loot`. Use
  `loot_list()` to see available files or pass an absolute path.
- **`file is N bytes, above the transfer limit`:** raise `max_bytes` up to the hard caps (upload
  64 MiB, download 16 MiB per call) or split the file.
- **`size mismatch after upload`:** the remote write was truncated (disk full, PTY line limit or
  remote filesystem issue). Keep `chunk_bytes` ≤ 2560; retry.
- **`remote output did not contain the transfer delimiters`:** the download command was
  interrupted or output was clipped. Raise the target-side stability, avoid interactive prompts,
  or run `base64 < file | tr -d '\r\n'` manually with `shell_execute`.
- **`file already exists; pass overwrite=true`:** downloads refuse to overwrite by default.

## Staging

- **`Pinggy HTTP tunnel did not publish an HTTPS URL`:** the HTTP tunnel exited before
  publishing; check `tunnel_logs` for the tunnel ID returned in the error path, and retry.
- **Browser shows a screening page instead of the file:** free Pinggy HTTP tunnels interject a
  browser check. Use `curl`, `wget`, `certutil -urlcache -f <url> <file>` or
  `Invoke-WebRequest` — non-browser clients pass through.
- **Second download returns 404:** `max_downloads=1` was consumed. `stage_list()` shows download
  counters and hits; start a new stage.
- **`HEAD` returns 404 after the slot is used:** expected; `HEAD` never consumes a slot but respects
  exhausted capacity.

## HTTP transport

- **Client gets `401 {"error":"unauthorized"}`:** `PINGGY_MCP_HTTP_TOKEN` is set; send
  `Authorization: Bearer <token>`. `/healthz` stays open.
- **Client gets `421`/invalid host errors:** DNS-rebinding protection rejected the `Host` header.
  Add the hostname (including port, or `name:*`) to `PINGGY_MCP_ALLOWED_HOSTS`; for browser-origin
  requests add the origin to `PINGGY_MCP_ALLOWED_ORIGINS`.
- **Server unreachable from another container:** keep `PINGGY_MCP_HOST=0.0.0.0` in compose, make
  sure the service names match `PINGGY_MCP_ALLOWED_HOSTS`, and do not publish the port unless
  required.
- **Docker state permission denied:** the mounted volume must be writable by UID 1000 (the
  `pinggy` user in the image).

## Audit

- **`audit_verify` returns `ok: false`:** the file was edited, truncated, reordered, or partly
  written by a crash. `broken_at_line` and `reason` pinpoint the first bad entry. Restore from a
  backup if available; do not continue trusting entries past the break.
- **`audit_tail` is empty:** no privileged action has been recorded yet, or `PINGGY_MCP_STATE_DIR`
  points to a different state directory than the one in use.
