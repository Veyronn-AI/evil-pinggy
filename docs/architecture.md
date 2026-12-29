# Architecture

This document explains how **Evil Pinggy** (`evil-pinggy`) turns Pinggy SSH tunnels into a
self-healing reverse-shell, pivoting, network-recon and staging workspace for an MCP client.

## Components

| Module | Responsibility |
| --- | --- |
| `server.py` | FastMCP tool surface (44 tools), tool annotations, HTTP gateway (bearer auth env/file + `/healthz`), CLI (`--version`, `--diagnose`), secret-file helpers, session auto-resume helper, signal-driven shutdown. |
| `channels.py` | `ReverseShellChannel` binds one `ShellListener` and one `Tunnel`; `ChannelManager` tracks renewers, performs free-tier zero-downtime migration (Keeper daemon + second tunnel), swaps tunnels when idle, resolves sessions and live successors. |
| `tunnels.py` | `TunnelSpec` validation, OpenSSH command construction, supervisor thread with unlimited reconnect backoff, proactive `auto_renew` watcher, `renew_deadline`/`renew_due_in`, manual renew, endpoint parsing, expiry tracking, `TunnelManager`. |
| `shells.py` | `ShellListener` (loopback TCP/TLS accept loop with 0.5s accept timeout, successor lookup), `ShellSession` (ring buffer, marker execution, scripts, transfers, `shell_hint`, optional transcripts), TLS context generation, PowerShell/cmd wrappers. |
| `payloads.py` | 44 validated payload templates per platform and transport (including `*_reconnect` loops), defaults, catalog filtering. |
| `pivots.py` | Reverse SOCKS5h pivot: `PivotEndpoint` (loopback SOCKS5 server + token-authenticated lane listener), target relay script, `PivotManager`. |
| `recon.py` | Survey scripts/parsers (POSIX + PowerShell), network topology map, target-side DNS resolution, HTTP(S) probe, port scan with banners/service labels — all with strict input validation. |
| `reporting.py` | Findings JSONL store (`findings.jsonl`) and Markdown engagement report builder/writer. |
| `opsec.py` | Graded opsec self-check: permissions, audit keying, command audit mode, transcripts, HTTP exposure/auth, token handling, UID, renewal and tunnel health. |
| `staging.py` | `StageServer` single-file HTTP server with unguessable path, atomic download slots, hit recording; `StageManager`. |
| `stores.py` | State paths (`~/.local/state/evil-pinggy`), permissions, ANSI stripping, redaction, path resolution, hash/HMAC-chained audit log, command audit mode, verification, tail/action counts, loot listing. |

## Reverse-shell sequence

```mermaid
sequenceDiagram
    participant Agent as MCP client
    participant Server as FastMCP server
    participant Listener as ShellListener (127.0.0.1)
    participant SSH as ssh -R (Pinggy)
    participant Edge as Pinggy edge
    participant Target as Target shell

    Agent->>Server: reverse_shell_start(transport)
    Server->>Listener: bind 127.0.0.1:ephemeral
    Server->>SSH: spawn (-p 443 -R 0:127.0.0.1:PORT)
    SSH-->>Edge: outbound tunnel
    Edge-->>SSH: tcp://host:port or tls://hostname
    SSH-->>Server: public endpoint parsed
    Server-->>Agent: channel_id, endpoint, payloads
    Agent->>Target: deliver payload (out of band)
    Target->>Edge: connect to public endpoint
    Edge->>SSH: forward bytes
    SSH->>Listener: local connection
    Listener->>Listener: TLS handshake (if tls) off accept loop
    Listener-->>Server: ShellSession created
    Agent->>Server: shell_wait(channel_id)
    Server-->>Agent: session_id
    Agent->>Server: shell_execute(session_id, "id")
    Server->>Target: wrapped command + marker
    Target-->>Server: output + marker:exit_code
    Server-->>Agent: output, exit_code, offsets
```

### SSH invocation

`build_ssh_command` produces:

```text
ssh -p 443 -T \
  -o BatchMode=yes -o PreferredAuthentications=none \
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=<state>/known_hosts \
  -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
  -o ConnectTimeout=15 -o LogLevel=ERROR \
  -R 0:127.0.0.1:<local_port> \
  [<token>+<kind>@pro.pinggy.io | <kind>@free.pinggy.io | free.pinggy.io] \
  [w:<ip-or-cidr>,...]
```

- Free HTTP uses bare `free.pinggy.io`; free TCP/TLS uses `tcp@` / `tls@` as the SSH username.
- Pro uses the token as username (`<token>@pro.pinggy.io` for HTTP, `<token>+tcp@pro.pinggy.io`
  and `<token>+tls@pro.pinggy.io` for TCP/TLS).
- `w:` is Pinggy's IP whitelist command.
- The token is redacted from logged events via `sanitized_command`.

### Tunnel supervisor

`Tunnel._supervise` runs in a daemon thread:

1. Sets state to `starting` (first run) or `reconnecting` and clears the per-epoch expiry.
2. Spawns `ssh` in a new session (`start_new_session=True`) so the process group can be terminated.
   - Transient spawn failures (`OSError`, `RuntimeError`, …) emit `spawn_failed`, increment
     `consecutive_failures`, stay in `reconnecting` and retry forever with backoff when
     `auto_reconnect=true`.
   - Permanent failure (`FileNotFoundError`, or any failure with `auto_reconnect=false`) sets
     `error` and exits the supervisor.
3. Reads stdout/stderr line by line (`LC_ALL=C`, `TERM=dumb`), strips ANSI and ingests:
   - public URLs (`https://…`, `tcp://host:port`, `tls://host` with implicit port 443);
   - `w:<whitelist>` confirmation lines;
   - `expire in N minutes` notices (sets `_expires_at`);
   - Pinggy error hints (`Could not setup`, `closed by remote host`, `Permission denied`).
4. When the process exits, state becomes `reconnecting` (or `error` if `auto_reconnect=false`),
   URLs are cleared, and the supervisor waits with exponential backoff (1s, 2s, 4s … capped at
   30s; reset to 1s after an epoch that published an endpoint, or 0.2s for a requested renewal).
5. Each epoch that publishes its first URL increments `url_generation`; all URLs are kept in
   `url_history` (bounded to the last 64 entries; snapshots expose the last 10).

`Tunnel._renew_watch` runs a second daemon thread when `auto_renew=true`: it waits until
`expires_at - renew_before_seconds` (default 120s, clamped 15–1800s), records an `auto_renew`
event and signals the current `ssh` process, which makes the supervisor start a fresh epoch.
`Tunnel.renew()` performs the same signal on demand (`renew_requested` event).
`Tunnel.wait_for_generation(previous, timeout)` lets `tunnel_renew` / `reverse_shell_renew` wait
until the new endpoint is published. With a Pro reserved port/domain the new epoch publishes the
same host:port; on free tier the endpoint rotates.

`Tunnel.wait_for_url(timeout, scheme=None)` blocks until a URL exists (optionally with a prefix
such as `https://`). `wait_for_endpoint(timeout)` polls until a URL parses into the tunnel's kind
(or the tunnel errors/stops). If startup ends in state `error`, `TunnelManager.start` stops the
tunnel, removes it from the registry and records `tunnel_start_failed` with the error detail.

### Channel auto-renew and free-tier migration

`ChannelManager` starts tunnels for channels with `auto_renew=false` when no Pro token is set
(the free tier) and runs `_renewer_loop` per channel instead. The loop polls
`tunnel.renew_due_in()` every second (derived from Pinggy's expiry notice and the channel's
`renew_before_seconds`), then calls `ChannelManager.renew(channel_id, trigger="auto",
blocking=False)`. Manual `reverse_shell_renew` uses the same path with a lock and `trigger="manual"`.

`_renew_channel_locked`:

1. **Pro token:** calls `tunnel.renew()` and waits for the next `url_generation` in place
   (`mode="tunnel_renew"`; the reserved endpoint stays stable).
2. **Free tier:** clones the tunnel spec and starts a replacement tunnel to the same listener
   (endpoint validated before proceeding).
3. **No live sessions:** stops the old tunnel, swaps `channel.tunnel`, appends a `swap` history
   entry (`mode="swap"`).
4. **Live sessions:** for each alive session:
   - `_probe_migration_context` (POSIX) runs one single-line probe over the old session to read
     `pwd`, available tools (`python3 socat bash openssl ncat nc node`) and whether the keeper PID
     file is alive (`kill -0`).
   - With `python3`: build a keeper launcher — either `keeper_launch` (write `KEEPER_SCRIPT`,
     config JSON and start detached with `setsid`/`nohup`) or `keeper_update` (atomic config
     rewrite for the running keeper). Without `python3`: build a detached `*_reconnect` payload
     launcher from the first compatible tool.
   - Windows sessions (`shell_hint` in `powershell`/`cmd`) get a detached `Start-Process`
     PowerShell reconnect command instead.
   - Run the launcher via `session.run_script` with the matching shell wrapper.
5. **Wait** up to `min(wait_seconds, 60)` for alive sessions whose ids are not in the baseline set.
   Keeper config changes trigger the keeper's content-hash watcher to close the old child and dial
   the replacement endpoint while the old tunnel still exists.
6. **On success:** if exactly one session migrated from a POSIX target, run `cd '<old pwd>'` on the
   new session; stop the old tunnel; swap `channel.tunnel`; append a `migration` history entry;
   audit `reverse_shell_renew` with methods, session ids and errors. Return the `renewal` object.
7. **On failure:** stop the replacement tunnel, keep the old tunnel (unless it was the Pro path),
   record `mode="failed"` or `"migration_failed"` with actionable `errors`; the watcher retries
   after 30s and a per-channel lock serializes concurrent renewals (`mode="busy"`).

The keeper script connects with optional TLS (`ssl._create_unverified_context()`), spawns
`/bin/sh` with pipes and pumps bytes in two threads (so TLS is handled in Python, never by passing
an `SSLSocket` fd to the child), watches SHA-256 of its config file every 0.3s, waits 0.25s before
rotating (so the launcher marker can return), shuts the socket down, terminates the child and
reconnects. Files: `/tmp/.pgxkeeper_<channel_id>.{py,json,pid}`.

### Listener and sessions

- `ShellListener` binds `127.0.0.1:<port>` (ephemeral by default), listens with backlog 32 and
  accepts in a dedicated thread.
- TLS listeners generate `certs/listener.crt` and `certs/listener.key` once with OpenSSL
  (RSA-2048, SHA-256, 90 days, TLS 1.2 minimum). Each TLS handshake runs in its own thread with a
  12-second timeout so a slow or broken client cannot stall the accept loop.
- Each accepted connection becomes a `ShellSession` with a reader thread, a 48 MiB `RingBuffer`
  with absolute offsets, an optional append-only raw transcript at `sessions/<id>.raw` (`0600`,
  disabled with `PINGGY_MCP_TRANSCRIPTS=off`) and a `shell_hint` updated by every execute/run_script
  call (`posix`, `powershell`, `cmd`) used for migration decisions.
- Listeners retain up to 64 sessions; the oldest is evicted and closed on overflow.
- `ShellListener.stop()` shuts down and closes the listening socket (accept loop uses a 0.5s
  timeout so closure wakes it), closes all sessions and wakes waiters.

`ChannelManager.wait_for_session` polls the alive-session set every 200ms (or returns the newest
alive session immediately with `include_existing=true`). Sessions remain addressable after they
close until evicted, so `shell_info` and transcripts stay useful.

**Session auto-resume.** `ShellListener.successor_for(session_id)` looks at a closed session and
returns the unique alive session connected at/after it (raises when more than one alive session
exists). `ChannelManager.find_live_session(session_id)` wraps that with channel lookup. Session
tools with `auto_resume=true` resolve through it and add `resumed_from` to the result; when no
successor exists they raise an actionable `RuntimeError`. `shell_read`, `shell_info` and
`shell_disconnect` stay bound to the original session object.

**Channel renewal.** `ChannelManager.renew` calls `Tunnel.renew`, waits for the next
`url_generation`, and audits `reverse_shell_renew`; the listener, buffers and closed sessions are
untouched.

### Marker protocol

`ShellSession.execute` sends a wrapped command and scans the ring buffer from the pre-send offset
for `\n<marker>:` where `<marker>` is `__PGX_<16 hex>__`:

| Shell | Wrapper |
| --- | --- |
| `posix` | `<command>; printf '\n<marker>:%s\n' "$?"` |
| `powershell` | `$global:LASTEXITCODE=0; <command>; $pgxOk=$?; $pgxCode=$LASTEXITCODE; if(-not $pgxOk -and -not $pgxCode){$pgxCode=1}; Write-Output "\`n<marker>:$pgxCode"` |
| `cmd` | `<command> & echo. & echo <marker>:unknown` |

- Exit code is parsed with `(-?\d+)[ \t]*\r?\n` after the marker; `cmd` yields `exit_code: null`.
- Output is everything before the marker, ANSI-stripped, with the echoed command line removed
  (`_strip_echo` matches the first line against the wrapper prefix, which also works for PTYs).
- When output exceeds `max_output_chars`, the middle is replaced with a notice and
  `output_truncated=true`; `start_offset`/`end_offset` let callers re-read the raw stream.
- One command runs at a time per session (`_exec_lock`, 2-second acquisition grace); a second
  caller receives a `busy` RuntimeError instead of interleaving output.
- Timeouts return partial output with `timed_out=true`; a late marker remains in the buffer and is
  ignored by the next command (each command uses a fresh random marker).

`ShellSession.run_script` wraps multi-line scripts into a single command:

- POSIX: `<decoder> | /bin/sh`, using the first working decoder found among `base64 -d`,
  `base64 -D` and `openssl base64 -d -A` (probed once and cached per session).
- PowerShell: `-EncodedCommand` of the UTF-16LE base64 script.
- cmd: the same encoded PowerShell command, wrapped with cmd marker semantics.

### File transfer

- **Upload (POSIX):** truncate remote file, append base64 chunks with `printf %s '<b64>' |
  <decoder> >> '<path>'`, then verify `wc -c`. Chunk size is forced into 256–2560 bytes to stay
  below canonical PTY line limits. Source SHA-256 is returned.
- **Upload (PowerShell / cmd):** chunks accumulate in a temporary `.b64` file under `$env:TEMP` via
  `WriteAllText`/`AppendAllText`, then decode to bytes with `[Convert]::FromBase64String`,
  remove the temp file and verify `(Get-Item).Length`. For cmd sessions, every PowerShell action is
  sent as `powershell -NoProfile -NonInteractive -EncodedCommand <b64>` so quotes in paths cannot
  break the cmd command line.
- **Download (POSIX):** check size with `wc -c`, emit start/end tags around
  `base64 < file | tr -d '\r\n'`, then extract between the *last* tag occurrences (so echoed
  command lines in PTYs do not confuse parsing), strip whitespace, validate base64.
- **Download (PowerShell):** `[Convert]::ToBase64String([IO.File]::ReadAllBytes(...))` between
  `Write-Output` tags.
- Downloads are written to a temp sibling, `chmod 0600`, then `os.replace`d; `overwrite=false`
  refuses existing files before and at replace time. Downloads default to 8 MiB and are hard-capped
  at 16 MiB per call; uploads are hard-capped at 64 MiB.

### Staging

- `StageServer` hashes the file at start, picks `/<24-byte urlsafe secret>` and serves on
  `127.0.0.1:0` with `ThreadingHTTPServer` (daemon threads).
- Handlers compare the path with `hmac.compare_digest`, open the file *before* reserving a slot so
  a missing file does not burn a `max_downloads=1` slot, then stream 256 KiB chunks.
- `HEAD` never consumes a slot and returns 404 when capacity is exhausted.
- Hits capture peer (`X-Forwarded-For`, then `X-Real-IP`, else socket peer), user-agent, bytes
  delivered, completion and status. Client disconnects are swallowed after recording the partial
  hit.
- `stage_file_start` waits for an `https://` URL from the HTTP tunnel, stores the public URL on the
  stage (so `stage_list` always shows it) and cleans up the stage and tunnel on any partial failure.

### Reverse SOCKS5 pivot data plane

`pivots.py` implements a second, independent data path:

```text
local SOCKS5h client ──► PivotEndpoint._socks_loop (127.0.0.1:socks_port)
                               │ pops one authenticated lane
                               ▼
                    PivotEndpoint._data_loop (127.0.0.1:data_port)
                               ▲   forwarded by Pinggy tunnel #2 (tcp or tls)
                               │
                target relay lanes (python3, detached with setsid/nohup)
                               │ dial internal host:port (remote DNS)
                               ▼
                      internal service
```

- Lanes connect to the data listener (wrapped in TLS when `transport="tls"`) and send
  `PGXPIVOT 1 <token>\n`. `_register_lane` validates the per-pivot random token (constant string
  comparison; wrong lanes increment `rejected_lanes`) and appends the socket to a condition-guarded
  deque.
- `_handle_socks` implements RFC 1928 no-auth CONNECT for IPv4, domain names and IPv6. Destination
  hosts with whitespace/control characters are rejected. `_acquire_lane` pops a lane after a
  non-blocking `select` dead-lane check; the proxy sends `CONNECT <host> <port>`, waits for
  `OK`/`ERR`, sends the SOCKS reply and then bridges bytes in two threads with byte counters.
- A failed/broken lane is discarded and the proxy retries with another lane until
  `connect_timeout`; `ERR` from the target maps to SOCKS failure immediately.
- The target relay (`RELAY_SCRIPT`) runs `lanes` threads; each lane connects, waits for one
  `CONNECT`, dials the destination, pipes both directions, then closes and reconnects in a loop
  (1s sleep on errors). The deploy script writes the relay via a quoted heredoc and launches it
  with `setsid python3` or `nohup python3`, passing host, port, token, lanes and TLS flag.
- `PivotManager` owns the tunnel, endpoint and metadata, audits `pivot_start`/`pivot_stop`, and
  cleans up on partial start. `ops_teardown` closes pivots before channels and tunnels.

### Recon and reporting

- `recon.py::build_survey_script` emits POSIX or PowerShell scripts that print
  `===PGX_SECTION <name>===` markers; `parse_survey_output` splits sections and
  `summarize_survey` derives `current_user_root`, `sudo_nopasswd`, `docker`, `suid_binaries` and
  `listening_services`. Sections are clipped to 8,000 characters for responses.
- `build_network_info_script` / `parse_network_info` run `ip -o addr`/`ifconfig`, routes,
  `resolv.conf`, `/etc/hosts`, `ip neigh`/`arp -an`, `ss`/`netstat` and produce structured
  interfaces (CIDR), routes, default gateways, DNS servers, hosts, neighbors, listen sockets and
  suggested scan targets (loopback/link-local excluded).
- `build_dns_resolve_script` / `parse_dns_resolve_output` run `socket.getaddrinfo` on the target
  for up to 64 validated names (`PGXDNS {json}` lines).
- `build_http_probe_script` / `parse_http_probe_output` fetch up to 32 validated http/https URLs
  with `urllib.request` (unverified TLS context, redirects followed), capturing status, title,
  selected headers, final URL and body preview (`PGXHTTP {json}` lines).
- `build_port_scan_script` validates targets (`expand_targets`: hostnames, IPs, CIDRs ≤ 256
  addresses) and ports (`parse_ports`: lists/ranges, ≤ 2048 ports, ≤ 131,072 probes), embeds them
  as a JSON literal inside a Python3 heredoc, and runs a `ThreadPoolExecutor` connect scan with a
  deadline. Open ports optionally read a sanitized banner (passive read + `HEAD /` elicitation on
  common web ports) and print `PGXOPEN ["host", port, "banner"]`; `PGXDONE` summarizes. The server
  enriches results with `service` labels from `SERVICE_BY_PORT` and `hosts_up`.
- `opsec.py::run_opsec_check` inspects state/artifact modes, `verify_audit_chain` (+ HMAC config),
  command audit mode, transcript mode, HTTP bind/auth, token env vs file, euid, channel renewal and
  tunnel health, returning graded checks with recommendations.
- `reporting.py::add_finding` appends validated findings to `findings.jsonl` (`0600`) under a
  lock and audits `finding_added`; `build_report` is a pure Markdown renderer receiving snapshots
  (channels, sessions, stages, findings, loot, audit verify result, action counts) and
  `write_report` writes atomically with mode `0600`.

### Audit chain

`stores.AuditLog` writes one JSON object per line:

```json
{"ts":"2026-12-28T12:00:00+00:00","action":"shell_execute","session_id":"sh-…","seq":42,"prev":"<sha256>","hash":"<sha256>"}
```

- `hash = sha256(canonical(entry_without_hash))` or, when `PINGGY_MCP_AUDIT_HMAC_KEY` is set,
  `HMAC-SHA256(key, canonical)`; `alg` records `"sha256"` or `"hmac-sha256"` and each entry's
  verification uses its own recorded algorithm. Canonical form is
  `json.dumps(..., default=str, ensure_ascii=True, sort_keys=True, separators=(",", ":"))`.
- `prev` is the previous entry's `hash`; the first entry uses 64 zeros.
- On first write in a process, `_load_tail` scans the last 128 KiB of the file to recover `seq`
  and `hash` from the last complete entry, so chains continue across restarts.
- `verify_audit_chain` recomputes every entry and reports `broken_at_line` and `reason` for the
  first mismatch (invalid JSON, wrong `seq`, `prev` mismatch, hash mismatch, unsupported `alg`,
  missing HMAC key); on success it returns `head_hash` and `keyed`.
- `PINGGY_MCP_AUDIT_COMMAND_MODE=hash` replaces executed command text with
  `sha256:<16 hex> chars=<n>` (`audit_command_text`); `full` keeps up to 2000 chars.
- Writes use `O_APPEND` with mode `0600` and never print to stdout (which carries the MCP stdio
  protocol).

### HTTP gateway

`_HttpGateway` wraps the FastMCP Starlette app:

- non-HTTP scopes (lifespan) pass through;
- `GET/HEAD /healthz` returns `{"status":"ok","service":"evil-pinggy","version":…}` without auth;
- if `PINGGY_MCP_HTTP_TOKEN` (or `PINGGY_MCP_HTTP_TOKEN_FILE`) is set, every other HTTP request
  must carry `Authorization: Bearer <token>` (constant-time comparison), otherwise `401` with
  `WWW-Authenticate: Bearer`;
- DNS-rebinding protection allows `127.0.0.1:*`, `localhost:*`, `[::1]:*`, `evil-pinggy:*`,
  legacy `pinggy-redteam:*` plus `PINGGY_MCP_ALLOWED_HOSTS`; origins allow loopback HTTP,
  `http://evil-pinggy:*`, legacy `http://pinggy-redteam:*` plus `PINGGY_MCP_ALLOWED_ORIGINS`;
- `PINGGY_MCP_TOKEN_FILE` is read as a fallback for `PINGGY_MCP_TOKEN`; explicit tool args win.

### Threading model

| Thread | Purpose |
| --- | --- |
| Tunnel supervisor (one per tunnel) | Spawns and reads `ssh`, handles reconnects and restart on renewal. |
| Tunnel renew watcher (Pro/auto_renew tunnels) | Sleeps until the renew window, then signals `ssh`. |
| Channel renewer (one per free-tier channel with auto_renew) | Polls `renew_due_in`, triggers zero-downtime migration, 30s failure backoff. |
| Signal shutdown thread | Runs `_shutdown()` then `os._exit(128+signal)` on SIGTERM/SIGINT. |
| Listener accept loop (one per channel) | Accepts loopback connections (0.5s timeout loop). |
| TLS handshake threads | Per-connection TLS handshake with 12s timeout. |
| Session reader (one per session) | Reads socket bytes into the ring buffer and transcript. |
| Stage server thread (one per stage) | `serve_forever` plus per-request handler threads. |
| Pivot SOCKS5 accept loop + per-client threads (one endpoint per pivot) | SOCKS5 handshake, lane acquisition, bidirectional bridge. |
| Pivot data accept loop + handshake threads | Validates lane token, pools authenticated lanes. |
| Target relay lane threads (on the target) | Reconnect loop, one `CONNECT` per connection, byte bridging. |
| Target keeper threads (on the target) | Socket→child and child→socket pumps, config-hash watcher, reconnect loop. |
| MCP server / event loop | Tool calls; blocking waits are short bounded polls or condition waits. |

Shared state is guarded by `threading.Condition`/`Lock` pairs; locks are never held across
subprocess execution or network I/O with external peers.
