# Auto-renewal and resilience

Evil Pinggy is built so tunnels and shells recover on their own and only stop when the operator
asks. This page covers the three layers — tunnel supervisor, channel migration and session
auto-resume — including the free-tier zero-downtime solution.

## Layer 1 — Tunnel supervisor

`Tunnel._supervise` (in `tunnels.py`) runs one daemon thread per tunnel:

1. **Indefinite reconnect.** With `auto_reconnect=true` (default), the supervisor keeps retrying
   until the tunnel is explicitly stopped:
   - SSH exit → state `reconnecting`, URLs cleared, exponential backoff 1s → 2s → 4s … capped at
     30s (reset to 1s whenever an epoch published an endpoint).
   - Transient spawn failure (`OSError`, `RuntimeError`, etc.) → event `spawn_failed`, state stays
     `reconnecting`, `consecutive_failures` increments and retries continue forever.
   - Permanent failure (`FileNotFoundError` — `ssh` not installed) or `auto_reconnect=false` →
     state `error`, supervisor exits (and `TunnelManager.start` cleans the tunnel up if this
     happens during startup).
2. **Keepalive.** `ssh` runs with `ServerAliveInterval=15`, `ServerAliveCountMax=3`,
   `ConnectTimeout=15`, `ExitOnForwardFailure=yes` and `BatchMode=yes` in its own session
   (`start_new_session=True`) so the whole process group can be signalled.
3. **State visibility.** `tunnel_status` exposes `state`, `reconnect_count`,
   `consecutive_failures`, `url_generation`, `url_history`, `events` and `recent_lines`.

Only these stop a tunnel: `tunnel_stop`, `tunnel_stop_all`, `reverse_shell_stop`,
`stage_stop(stop_tunnel=true)`, `pivot_stop`, `ops_teardown`, or process shutdown. Shutdown handles
`SIGTERM`/`SIGINT` in a cleanup thread that stops pivots → channels → stages → tunnels and then
exits with `128+signal`, so MCP clients and Docker do not leave orphaned `ssh` processes.

### Tunnel-level proactive renewal

When Pinggy prints `Your tunnel will expire in N minutes`, the tunnel records
`expires_at = now + N minutes`. Tunnels with `auto_renew=true` (all generic tunnels, and channels
created with a Pro token) run a watcher that signals `ssh` at
`renew_at = expires_at - renew_before_seconds` (default 120s, clamped 15–1800s), causing a fresh
epoch. `tunnel_renew` performs the same on demand and waits for the new `url_generation`.

## Layer 2 — Channel zero-downtime migration (free tier)

Free Pinggy tunnels get a **new random host:port on every epoch**, so a plain tunnel reconnect
would strand any delivered payload. Free-tier channels (`token` unset, `auto_renew=true`) therefore
disable tunnel-level auto-renew and run a **channel migration supervisor** instead:

`ChannelManager._renewer_loop` wakes every second, reads `tunnel.renew_due_in()` (based on
Pinggy's expiry notice) and, when due, calls `ChannelManager.renew(channel_id, trigger="auto")`.
Manual `reverse_shell_renew` calls the same path with `trigger="manual"`.

### Migration algorithm (`_renew_channel_locked`)

```text
old tunnel alive ──► open replacement tunnel (same listener, auto_renew=false)
                          │
             ┌────────────┴─────────────┐
       no live sessions             live sessions
             │                          │
        stop old tunnel            per live session:
        swap channel.tunnel          probe cwd/tools/keeper
        mode="swap"                     │
                                    launch (see below)
                                        │
                              wait for new alive session(s)
                              (baseline ids excluded, timeout 5-60s)
                                        │
                         success: restore cwd (single target),
                                  stop old tunnel, swap channel.tunnel,
                                  history entry reason="migration"
                         failure: stop replacement, keep old tunnel,
                                  mode="migration_failed" + errors
```

`reverse_shell_renew` returns the snapshot plus a `renewal` object:

```json
{
  "renewed": true,
  "migrated": true,
  "mode": "migration",
  "trigger": "auto",
  "old_tunnel_id": "tn-871e07",
  "new_tunnel_id": "tn-bcdc8f",
  "old_endpoint": {"host": "ppbag-….run.pinggy-free.link", "port": 37743},
  "new_endpoint": {"host": "ffdks-….run.pinggy-free.link", "port": 34677},
  "sessions_launched": ["sh-9c13e4"],
  "new_sessions": ["sh-c14b3d"],
  "methods": {"sh-9c13e4": "keeper_launch"},
  "cwd_restored": true,
  "errors": []
}
```

`endpoint_rotated` stays relative to the channel's initial endpoint; `tunnel_history` records
`start`, `swap` and `migration` entries with endpoint and new session ids (last 20 kept, last 6
shown).

### Keeper daemon (`keeper_launch` / `keeper_update`)

For POSIX sessions with `python3`, migration deploys and drives a persistent keeper:

- Files on the target: `/tmp/.pgxkeeper_<channel_id>.py`, `.json` (config), `.pid`.
- Config: `{"host": "<new endpoint host>", "port": <port>, "tls": <bool>}`.
- Script: connects to the endpoint (TLS with `ssl._create_unverified_context()` when `tls`),
  spawns `/bin/sh` with pipes, and pumps bytes in two threads (`socket_to_child` /
  `child_to_socket`) — this also makes TLS work, since an `SSLSocket` is never handed to the child.
- Config watcher: every 0.3s it hashes the config file; on change it waits 0.25s (lets the
  launcher's marker return), shuts the socket down and terminates the child; the main loop then
  reconnects with the new config. Signature is a SHA-256 of the file contents, so coarse mtime
  resolution or identical-size edits cannot hide a change.
- PID file lets migration detect a live keeper (`kill -0 $(cat …pid)`):
  - `keeper_launch`: no live keeper → write script + config, start detached with `setsid` (or
    `nohup`), keeper immediately dials the replacement endpoint, new session appears while the old
    tunnel is still alive, then the old tunnel is retired.
  - `keeper_update`: keeper alive → atomically replace the config (`.tmp` + `mv`), keeper rotates
    its shell connection to the replacement endpoint, migration waits for the new session and
    retires the old tunnel.
- One keeper process survives every renewal — there is no accumulation of reconnect loops.
- Cwd restore: when the channel had exactly one live POSIX session, the new session runs
  `cd '<old cwd>'` after connecting (`cwd_restored=true`). Shell variables and background jobs are
  not transferred.

### Fallback without Python3 (`payload_<name>`)

If `python3` is absent, migration probes for `socat`, `bash` (`/dev/tcp`), `ncat`, `nc` and
`node` (TLS: `socat`, `openssl`, `ncat`) and launches the matching `*_reconnect` payload detached
with `setsid`/`nohup`. That renewal succeeds, but each renewal starts a new loop — clean old loops
target-side. If no mechanism exists, migration records an actionable error and keeps the old tunnel
(alive) while stopping the replacement.

### Windows sessions

Detected via `session.shell_hint` (`powershell`/`cmd`, updated by every execute/run_script call).
Migration launches `powershell_encoded_reconnect` / `powershell_tls_encoded_reconnect` with
`Start-Process -WindowStyle Hidden -ArgumentList "-NoProfile","-EncodedCommand",…` through the
matching wrapper (`powershell` or cmd-bridged `-EncodedCommand`). No keeper daemon exists on
Windows, so each renewal spawns another reconnect process — clean old loops target-side.

### Pro token channels (`renewal_mode: "tunnel"`)

Channels created with a Pinggy Pro token keep tunnel-level auto-renew. Opening a second tunnel
with the same reserved port could conflict, so `reverse_shell_renew`/watcher renews the existing
tunnel in place (`mode: "tunnel_renew"`), preserving the reserved host:port. Deliver
`*_reconnect` payloads so the target returns to the stable endpoint automatically after the epoch.
The channel snapshot reports `renewal_mode: "tunnel"`.

### Failure handling

- Replacement tunnel fails to start/ publish → `mode: "failed"`, old tunnel untouched.
- No session could be prepared → `mode: "migration_failed"`, replacement stopped, old tunnel kept.
- Target does not reconnect within the timeout (5–60s, derived from `wait_seconds`) →
  `mode: "migration_failed"`, replacement stopped, old tunnel kept, errors recorded.
- After a failed automatic migration the watcher waits 30s before retrying.
- A lock (`channel.renew_lock`) serializes manual and automatic renewals; a concurrent watcher run
  returns `mode: "busy"`.

## Layer 3 — Session auto-resume

`ShellListener` keeps session objects until retention eviction (64 per listener). Session tools
(`shell_execute`, `shell_run_script`, `shell_send_raw`, `shell_upload`, `shell_download`) accept
`auto_resume: bool = true`:

1. Requested session alive → use it (`resumed_from` absent).
2. Closed → `listener.successor_for(session_id)`:
   - exactly one alive session on the same listener → continue there and add
     `"resumed_from": "<old id>"`;
   - zero → `RuntimeError("session … is closed and no reconnected target is alive …")`;
   - multiple → `RuntimeError("multiple live sessions exist; pick one explicitly with shell_sessions: …")`.
3. `auto_resume=false` addresses the original session strictly.

`shell_read`, `shell_info` and `shell_disconnect` stay bound to the original session because
offsets/metadata belong to it.

After a channel migration, old target sockets die with the old tunnel; the new keeper session is
the unique alive session, so the next call with the old `session_id` resumes transparently.

## Self-healing payloads (`*_reconnect`)

- POSIX: `while :; do <command>; sleep 2; done`.
- PowerShell: `while($true){ try { <shell> } catch {}; close; Start-Sleep -Seconds 3 }`.
- Encoded variants: `powershell_encoded_reconnect`, `powershell_tls_encoded_reconnect`.

They dial the same host:port forever. On Pro stable endpoints that is exactly what is needed; on
free tier, the channel keeper migration (Layer 2) is what handles endpoint rotation.

## Recommended unattended setup

1. Use `transport="tls"` and `auto_renew=true` (defaults) for every channel.
2. On free tier, do nothing else for POSIX+Python3 targets: keeper migration handles expiry.
   Start with a non-reconnect payload if you want a single keeper (no leftover loops).
3. On Pro, deliver `*_reconnect` payloads so shells return to the reserved endpoint.
4. Keep `auto_resume=true` and treat `resumed_from` in results as the reconnect signal.
5. Start `pivot_start` for internal work — pivot lanes reconnect independently of the shell.
6. End engagements with `pivot_list`/`reverse_shell_list`/`stage_list`, `ops_teardown`,
   `audit_verify`, `opsec_check`, then clean target artifacts (`pkill -f pgxkeeper_`,
   `pkill -f pgxpivot_`) and archive/delete the state directory.

## What resilience does not cover

- **Process death with `SIGKILL`.** Detached ssh/keeper/relay processes may survive until
  keepalive/cleanup. Prefer `ops_teardown` or normal shutdown (SIGTERM is handled gracefully).
- **No live session at expiry.** The channel swaps tunnels; fresh payloads are required.
- **Target reboot.** Keeper and reconnect loops are ordinary processes, not persistence.
- **Failed keeper detection.** A stale/reused PID file could make migration think a keeper exists;
  `reverse_shell_renew` returns `migration_failed` errors instead of silently dropping the old
  tunnel.
- **Multiple simultaneous targets.** Keeper migration still launches per session, but cwd restore
  is skipped and auto-resume requires explicit session ids.
- **Non-Python POSIX / Windows fallback.** New reconnect loop per renewal; old loops persist until
  cleaned target-side.
