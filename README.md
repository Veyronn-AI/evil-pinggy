<div align="center">
  <img src="assets/banner.svg" alt="Evil Pinggy by Veyronn Technologie" width="100%">
</div>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-4be8a8.svg"></a>
  <a href="pyproject.toml"><img alt="Python 3.10+" src="https://img.shields.io/badge/Python-3.10%2B-3776ab.svg"></a>
  <img alt="MCP 1.x" src="https://img.shields.io/badge/MCP-1.x-ff5f56.svg">
  <img alt="Tools: 44" src="https://img.shields.io/badge/tools-44-ffc857.svg">
  <img alt="Payloads: 44" src="https://img.shields.io/badge/payloads-44-4be8a8.svg">
  <img alt="Free tier: zero-downtime migration" src="https://img.shields.io/badge/free%20tier-zero--downtime%20migration-67d8f2.svg">
  <a href="Dockerfile"><img alt="Docker ready" src="https://img.shields.io/badge/Docker-ready-2496ed.svg"></a>
  <a href="tests"><img alt="Tests: pytest" src="https://img.shields.io/badge/tests-pytest-4be8a8.svg"></a>
</p>

**Evil Pinggy** turns [Pinggy](https://pinggy.io/) tunnels into a complete AI-driven red-team
arsenal over MCP: **free-tier reverse shells that survive endpoint rotation**, unlimited tunnel
self-healing, a reverse SOCKS5h pivot, internal network mapping, port scanning with banners,
target-side DNS and HTTP probing, structured post-exploitation surveys, validated file movement,
HTTPS staging, hash-chained (optionally HMAC-keyed) auditing, an opsec self-check, findings and
Markdown engagement reports — all without leaving the agent chat.

Built and maintained by **Veyronn Technologie**.

> [!WARNING]
> Use this project only against systems you own or are explicitly authorized to test.
> You are responsible for complying with the law and the rules of your engagement.

---

## Table of contents

- [Why red teamers use it](#why-red-teamers-use-it)
- [Free-tier zero-downtime auto-renewal](#free-tier-zero-downtime-auto-renewal)
- [Quick start](#quick-start)
- [Register the MCP server](#register-the-mcp-server)
- [60-second tour](#sixty-second-tour)
- [Tool reference](#tool-reference)
- [Payload catalog](#payload-catalog)
- [Transports and encryption](#transports-and-encryption)
- [Deployment](#deployment)
- [Configuration](#configuration)
- [OPSEC hardening](#opsec-hardening)
- [State and artifacts](#state-and-artifacts)
- [Security model](#security-model)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)
- [Development](#development)
- [Documentation](#documentation)

## Why red teamers use it

- **Free-tier shells that never die.** Before Pinggy's expiry notice, `auto_renew` opens a
  **second tunnel** to the same listener, pushes the new endpoint to the target through a
  persistent Python3 **keeper** daemon, switches the live shell over, restores the working
  directory and retires the old tunnel. No payload re-delivery, no dropped engagement — works with
  the anonymous free tier, not just Pro.
- **Tunnels that never give up without you.** `auto_reconnect` retries forever (transient spawn
  failures included) with 1s → 30s backoff and SSH keepalive; manual `tunnel_renew` /
  `reverse_shell_renew` force a fresh epoch; Pro token channels renew the stable reserved endpoint
  in place. Only `tunnel_stop`, `reverse_shell_stop` or `ops_teardown` end a tunnel.
- **Session auto-resume.** If a session closed and exactly one reconnected target is alive on the
  same channel, `shell_execute`, `shell_run_script`, `shell_send_raw`, `shell_upload` and
  `shell_download` continue there automatically and report `resumed_from`.
- **Self-healing payloads.** 44 payload variants across POSIX, Windows, TCP and TLS — including
  `*_reconnect` loops for bash, nc/ncat/busybox/telnet, socat, python, node, openssl and
  PowerShell.
- **Reverse SOCKS5h pivot in one call.** `pivot_start` spins a loopback SOCKS5h proxy, opens a
  second Pinggy tunnel (TCP or TLS) and detaches a token-authenticated Python3 relay on the target.
  Route `nmap`, `nuclei`, `curl`, `ffuf` or anything else through `socks5h://127.0.0.1:<port>` with
  DNS resolved on the target. Lanes reconnect by themselves.
- **Network-level reconnaissance.** `shell_network_info` parses interfaces/CIDRs, routes, default
  gateways, DNS servers, `/etc/hosts`, ARP neighbors, listening sockets and suggests scan targets.
  `shell_port_scan` adds service labels, banners (passive + HTTP HEAD elicitation) and `hosts_up`.
  `shell_dns_resolve` and `shell_http_probe` cover internal DNS and web services.
- **AI-ready post-exploitation.** `shell_survey` returns structured host sections plus heuristic
  signals (`sudo_nopasswd`, `docker`, `suid_binaries`, …). `finding_add`, `finding_list` and
  `report_generate` turn validated issues into an engagement report with channels, sessions, loot
  and audit summary.
- **OPSEC built in.** `opsec_check` grades permissions, audit keying, command logging mode,
  transcripts, HTTP auth/exposure, token handling, UID, channel renewal and tunnel health — with
  concrete recommendations. Supports token files, HMAC-keyed audit chains, hash-only command
  logging and disabling raw transcripts.
- **Marker-delimited execution.** `shell_execute` appends a random marker and waits for it, so
  output and exit codes stay clean even on a dumb `sh` with no TTY. `shell_run_script` runs
  multi-line POSIX, PowerShell or cmd scripts through an encoded single-line wrapper.
- **Durable session buffer.** 48 MiB ring buffer per session with absolute offsets; poll with
  `shell_read` or long-poll with `wait_seconds` for background jobs.
- **Validated file movement & one-shot staging.** Binary-safe base64 transfers with remote size
  checks, SHA-256 and atomic `0600` writes; `stage_file_start` serves one payload behind a 192-bit
  unguessable HTTPS path with `max_downloads=1`.
- **Tamper-evident audit trail.** Every tunnel, renewal, migration, command, transfer, pivot, recon
  run, staged download and finding goes into a hash-chained `audit.jsonl` (optionally HMAC-SHA256
  keyed); `audit_verify` recomputes the chain.
- **Agent-native MCP surface.** 44 tools with titles and safety annotations (`readOnlyHint`,
  `destructiveHint`, `idempotentHint`, `openWorldHint`).
- **Sidecar ready.** Streamable HTTP with optional bearer token (env or file), DNS-rebinding
  protection, `/healthz`, non-root read-only Docker image and hardened compose file.

## Free-tier zero-downtime auto-renewal

Free Pinggy tunnels expire after ~60 minutes and rotate their public host:port whenever the SSH
epoch changes. Evil Pinggy solves this for channel shells with a **channel-level migration
supervisor**:

```text
                 before expiry (renew_before_seconds, default 120s)
                                     │
        ┌────────────────────────────┴────────────────────────────┐
        │ 1. open replacement Pinggy tunnel → same 127.0.0.1 listener │
        │ 2. push new endpoint to target (through the live session)  │
        │    • Python3 present → keeper_launch (first time)          │
        │      or keeper_update (persistent keeper daemon)           │
        │    • otherwise → detached *_reconnect payload fallback     │
        │ 3. wait for the new session to authenticate on the listener │
        │ 4. restore cwd (single-target POSIX), retire old tunnel     │
        └────────────────────────────────────────────────────────────┘
```

- **Keeper daemon** (`/tmp/.pgxkeeper_<channel>.py` + `.json` + `.pid` on the target): a small
  Python3 loop that reads `{host, port, tls}` from its config file, connects (TLS with an
  unverified context when needed), runs `/bin/sh` with pipe pumps, and watches the config file's
  SHA-256. When the config changes, it closes the old shell and reconnects to the new endpoint —
  one persistent process across every renewal (no loop accumulation).
- **No live sessions:** the channel simply swaps to a new tunnel and fresh payloads.
- **Pro token channels** (`renewal_mode: "tunnel"`): renew the stable reserved endpoint in place
  instead of opening a second tunnel. `*_reconnect` payloads come back on their own; a keeper is
  not launched automatically.
- **Auto-resume:** after migration, calls that still use the old `session_id` continue on the new
  session and return `resumed_from`. The working directory is restored when there is a single
  target.
- **Visible in status:** `reverse_shell_status` exposes `auto_renew`, `renewal_mode`, `renew_at`,
  `renew_due_in_seconds`, `tunnel_history` (start/swap/migration with endpoints and new sessions)
  and `reverse_shell_renew` returns a `renewal` object (`mode`, `migrated`, `methods`, `errors`,
  `cwd_restored`).
- **Fallback without Python3:** a detached `bash_dev_tcp_reconnect` / `socat_reconnect` /
  hardened TLS variant is launched instead; it survives that renewal, but each renewal launches a
  new loop — prefer Python3 targets for the keeper.
- **Cleanup:** `pkill -f pgxkeeper_` on the target removes the keeper when the engagement ends;
  `channel_id` is embedded in the process command line for easy targeting.

Details, failure modes and Pro behavior: [docs/resilience.md](docs/resilience.md).

## Quick start

**Requirements:** Python 3.10+, OpenSSH client (`ssh`), OpenSSL (for TLS transport). Linux is the
primary platform; macOS works for POSIX-target workflows; Windows works for the MCP server itself
when `ssh` is on `PATH`.

```bash
git clone https://github.com/Veyronn-AI/evil-pinggy.git
cd evil-pinggy

# with uv (recommended)
uv venv --allow-existing .venv
uv pip install --python .venv/bin/python -e .

# or with pip
python3 -m venv .venv
.venv/bin/pip install -e .

# verify prerequisites, outbound Pinggy reachability and state paths
.venv/bin/evil-pinggy --diagnose
```

`--diagnose` prints JSON and exits `0` when healthy, `1` when degraded:

```json
{
  "ok": true,
  "version": "2.0.0",
  "server_name": "evil-pinggy",
  "ssh_path": "/usr/bin/ssh",
  "openssl_path": "/usr/bin/openssl",
  "outbound_pinggy_443": true,
  "state_writable": true,
  "default_token_configured": false,
  "transcripts_enabled": true
}
```

Both `evil-pinggy` and the legacy alias `pinggy-redteam-mcp` point to the same entry point; the
module runs via `python -m evil_pinggy`. Export `EVIL_PINGGY_STATE_DIR` (or legacy
`PINGGY_MCP_STATE_DIR`) to relocate state.

## Register the MCP server

### Claude Code

```bash
claude mcp add evil-pinggy -- /absolute/path/to/evil-pinggy/.venv/bin/evil-pinggy
```

### opencode

opencode v2 keeps named servers under `mcp.servers`. Merge this into
`~/.config/opencode/opencode.json`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "evil-pinggy": {
        "type": "local",
        "command": [
          "/absolute/path/to/evil-pinggy/.venv/bin/evil-pinggy"
        ],
        "environment": {
          "EVIL_PINGGY_STATE_DIR": "/home/you/.local/state/evil-pinggy"
        },
        "protocol": "legacy"
      }
    }
  }
}
```

`protocol: "legacy"` skips opencode's 2026-07-28 probe, which this server does not implement.
Restart opencode after editing the config, then check `opencode mcp list`.

### Claude Desktop / Cursor / VS Code

Use the same executable in their `mcpServers` JSON block:

```json
{
  "mcpServers": {
    "evil-pinggy": {
      "command": "/absolute/path/to/evil-pinggy/.venv/bin/evil-pinggy",
      "env": {
        "EVIL_PINGGY_STATE_DIR": "/home/you/.local/state/evil-pinggy"
      }
    }
  }
}
```

### Remote or sidecar clients (Streamable HTTP)

Start the server with `PINGGY_MCP_TRANSPORT=streamable-http` (see [Deployment](#deployment)) and
point the client at `http://HOST:8799/mcp`:

```json
{
  "mcpServers": {
    "evil-pinggy": {
      "type": "http",
      "url": "http://127.0.0.1:8799/mcp",
      "headers": {
        "Authorization": "Bearer ${PINGGY_MCP_HTTP_TOKEN}"
      }
    }
  }
}
```

## Sixty-second tour

```text
1. reverse_shell_start(transport="tls")
     -> channel_id "rs-4f2a", endpoint tls://bwubc-….run.pinggy-free.link:443,
        auto_renew true, renewal_mode "migration", renew_at "...",
        payloads {python3_tls, python3_tls_reconnect, socat_tls, ncat_tls, openssl_tls,
                  node_tls, php_tls, ruby_tls, powershell_tls, …}  (44 variants total)

2. Deliver a payload to the target (prefer a *_reconnect variant; the keeper takes over on the
   first automatic migration anyway with Python3 targets).

3. shell_wait(channel_id="rs-4f2a")
     -> connected: true, session_id "sh-91c3", peer, transcript_path

4. shell_survey(session_id="sh-91c3")
     -> sections {identity, os, host, network, listeners, processes, sudo, suid,
                  capabilities, cron, docker, env_keys}
        signals {current_user_root, sudo_nopasswd, docker, suid_binaries, listening_services}

5. shell_network_info(session_id="sh-91c3")
     -> interfaces [{name: "eth0", cidr: "10.0.4.15/24"}], default_gateways ["10.0.4.1"],
        dns_servers ["10.0.4.2"], neighbors [...], listen_sockets [...],
        suggested_scan_targets ["10.0.4.0/24"]   # ranges <= 256 addresses

6. shell_port_scan(session_id="sh-91c3", targets=["10.0.4.0/24"], ports="22,445,3389,8080")
     -> open_ports [{host: "10.0.4.12", port: 445, service: "microsoft-ds", banner: ""}, ...],
        hosts_up ["10.0.4.12", "10.0.4.20"], scan_complete true

   shell_dns_resolve(session_id="sh-91c3", names=["db.internal", "intranet.corp"])
   shell_http_probe(session_id="sh-91c3", urls=["http://10.0.4.12:8080/"])
     -> [{status: 200, title: "Internal Portal", headers: {...}, body_preview: "..."}]

7. pivot_start(session_id="sh-91c3", transport="tcp", lanes=3)
     -> pivot_id "pv-6db4ec", socks5 "socks5h://127.0.0.1:44117", deployed: true
     -> proxychains4 -q nmap -sT -Pn 10.0.4.12

8. shell_upload / shell_run_script / shell_download for tooling and loot
   stage_file_start("payload.elf", max_downloads=1) for one-shot HTTPS delivery

9. finding_add(title="Docker socket writable", severity="critical", target="app-02",
               evidence="uid=1000(app) groups=...,998(docker)")
   report_generate(local_path="engagement-report.md")
   opsec_check() -> graded posture report; audit chain intact
```

When Pinggy expiry approaches (or you call `reverse_shell_renew`), the channel watcher opens a
second tunnel, pushes the new endpoint through the keeper, waits for the new session, restores the
working directory and retires the old tunnel. Keep using the same `session_id`: auto-resume maps
it to the migrated session and reports `resumed_from`.

## Tool reference

### Diagnostics and OPSEC

| Tool | Description |
| --- | --- |
| `pinggy_diagnostics()` | ssh/openssl versions, outbound `free.pinggy.io:443` reachability, state writability, active counters, secret-file/audit/transcript modes. |
| `opsec_check()` | Graded local posture audit: permissions, audit chain keying, command audit mode, transcripts, HTTP exposure/auth, token env vs file, UID, channel renewal, tunnel health. |

### Generic tunnels

| Tool | Parameters | Description |
| --- | --- | --- |
| `tunnel_start` | `local_port`, `kind="tcp"` (`http`/`tcp`/`tls`), `token?`, `ip_whitelist?`, `auto_reconnect=true`, `wait_seconds=25`, `auto_renew=true`, `renew_before_seconds=120` | Tunnel an existing localhost service through Pinggy. |
| `tunnel_status` | `tunnel_id` | State, endpoint, generations, reconnects, expiry/renew window, failures, recent output/events. |
| `tunnel_list` | `include_stopped=false` | List tunnels with state and endpoints. |
| `tunnel_logs` | `tunnel_id`, `lines=80` | Tail the raw SSH tunnel log. |
| `tunnel_stop` | `tunnel_id` | Stop one tunnel (an attached shell listener keeps running). |
| `tunnel_stop_all` | — | Stop every running tunnel. |
| `tunnel_renew` | `tunnel_id`, `wait_seconds=20` | Force a fresh SSH epoch, wait for the new endpoint generation. |

### Reverse-shell channels

| Tool | Parameters | Description |
| --- | --- | --- |
| `reverse_shell_start` | `transport="tcp"` (`tcp`/`tls`), `local_port?`, `token?`, `ip_whitelist?`, `auto_reconnect=true`, `wait_seconds=30`, `auto_renew=true`, `renew_before_seconds=120` | Start a loopback listener + Pinggy tunnel. Free tier uses `renewal_mode="migration"`; Pro tokens use `renewal_mode="tunnel"`. |
| `reverse_shell_status` | `channel_id`, `include_payloads=true` | Endpoint, rotation warning, listener, renewal mode/`renew_at`/`renew_due_in_seconds`, `tunnel_history`, sessions. |
| `reverse_shell_payloads` | `channel_id`, `names?`, `platform="all"` (`all`/`posix`/`windows`) | Generate payloads for the current endpoint; omit `names` for all 44 variants. |
| `reverse_shell_list` | — | List channels with endpoints and session counts. |
| `reverse_shell_stop` | `channel_id` | Stop listener, renewer, sessions and tunnel. |
| `reverse_shell_renew` | `channel_id`, `wait_seconds=25` | Zero-downtime renewal with live-session migration (free tier) or in-place endpoint renewal (Pro). Returns `renewal` details. |

### Sessions

| Tool | Parameters | Description |
| --- | --- | --- |
| `shell_wait` | `channel_id?`, `timeout_seconds=120`, `include_existing=true` | Block until a target connects (max 300s). |
| `shell_sessions` | `channel_id?` | Sessions alive and closed, with peer, byte counts, transcript path, `shell_hint`. |
| `shell_execute` | `session_id`, `command`, `timeout_seconds=60`, `shell="posix"` (`posix`/`powershell`/`cmd`), `max_output_chars=200000`, `auto_resume=true` | Run one single-line command; returns output, exit code, timing, buffer offsets. |
| `shell_run_script` | `session_id`, `script`, `shell="posix"`, `timeout_seconds=60`, `max_output_chars=200000`, `auto_resume=true` | Run a multi-line script as one base64/`-EncodedCommand` wrapper. |
| `shell_read` | `session_id`, `offset=0`, `max_chars=20000`, `wait_seconds=0` | Read the raw buffer from an absolute offset; `wait_seconds` long-polls (max 60s). |
| `shell_send_raw` | `session_id`, `text?`, `control?`, `append_newline=false`, `auto_resume=true` | Send verbatim bytes or a control key (`ctrl-c`, `ctrl-d`, `ctrl-z`, `ctrl-backslash`, `enter`, `tab`, `escape`). |
| `shell_upload` | `session_id`, `local_path`, `remote_path`, `shell="posix"`, `chunk_bytes=2048`, `max_bytes=64MiB`, `auto_resume=true` | Binary-safe upload with size verification and SHA-256. |
| `shell_download` | `session_id`, `remote_path`, `local_path`, `shell="posix"`, `max_bytes=8MiB`, `overwrite=false`, `auto_resume=true` | Binary-safe download, atomic `0600` write, SHA-256 returned. |
| `shell_info` | `session_id` | Metadata, transcript state and buffer offsets. |
| `shell_disconnect` | `session_id` | Close one target connection; the listener stays up. |

### Post-exploitation survey and network recon

| Tool | Parameters | Description |
| --- | --- | --- |
| `shell_survey` | `session_id`, `shell="posix"` (`posix`/`powershell`/`cmd`), `timeout_seconds=60`, `auto_resume=true` | Structured host survey + heuristic signals. Env section lists variable names only. |
| `shell_network_info` | `session_id`, `timeout_seconds=30`, `auto_resume=true` | Parsed interfaces/CIDRs, routes, default gateways, DNS servers, `/etc/hosts`, ARP neighbors, listening sockets, suggested scan targets (no Python required). |
| `shell_dns_resolve` | `session_id`, `names`, `timeout_seconds=30`, `auto_resume=true` | Resolve up to 64 hostnames from the target's DNS view (python3/python required). |
| `shell_http_probe` | `session_id`, `urls`, `timeout_seconds=30`, `per_request_timeout_ms=4000`, `max_body_chars=1200`, `auto_resume=true` | Fetch up to 32 HTTP(S) URLs from the target: status, title, key headers, final URL, body preview. Self-signed certs accepted. |
| `shell_port_scan` | `session_id`, `targets`, `ports="22,80,443,445,3389,8080,8443"`, `timeout_seconds=120`, `connect_timeout_ms=800`, `workers=64`, `grab_banners=true`, `banner_timeout_ms=600`, `auto_resume=true` | Parallel TCP scan on the target with service labels, banners (passive + HTTP HEAD), `hosts_up`, partial results on deadline. |

### Pivots

| Tool | Parameters | Description |
| --- | --- | --- |
| `pivot_start` | `session_id`, `transport="tcp"` (`tcp`/`tls`), `token?`, `lanes=3` (1–16), `local_socks_port=0`, `auto_deploy=true`, `deploy_wait_seconds=8`, `wait_seconds=25`, `auto_resume=true` | Loopback SOCKS5h proxy + second Pinggy tunnel + detached Python3 relay. Returns `socks5h://127.0.0.1:<port>`. |
| `pivot_status` | `pivot_id` | SOCKS address, lane readiness, counters, bytes, errors, tunnel state. |
| `pivot_list` | — | Active pivots. |
| `pivot_stop` | `pivot_id` | Stop proxy, lanes and tunnel. |

### Staging, loot and audit

| Tool | Parameters | Description |
| --- | --- | --- |
| `stage_file_start` | `local_path`, `token?`, `max_downloads=0` | Serve one file over Pinggy HTTPS behind an unguessable path. |
| `stage_list` | — | Active stages with public URL, counters and recent hits. |
| `stage_stop` | `stage_id`, `stop_tunnel=true` | Stop a stage and its tunnel. |
| `loot_list` | `limit=200` | List loot files, newest first. |
| `audit_tail` | `limit=50`, `action?` | Latest audit entries, optionally filtered by action. |
| `audit_verify` | — | Recompute the chain, report first broken link, `head_hash` and `keyed`. |

### Findings and report

| Tool | Parameters | Description |
| --- | --- | --- |
| `finding_add` | `title`, `severity="medium"` (`critical`/`high`/`medium`/`low`/`info`), `target?`, `description?`, `evidence?`, `session_id?`, `channel_id?`, `cve?` | Record a validated finding in `findings.jsonl` (0600) and audit it. |
| `finding_list` | `severity?`, `limit=200` | List findings chronologically. |
| `report_generate` | `local_path?` | Markdown engagement report (findings by severity, channels, sessions, stages, loot, audit integrity + action counts). Optional atomic `0600` file. |

### Teardown

| Tool | Parameters | Description |
| --- | --- | --- |
| `ops_teardown` | — | Emergency stop for every pivot, channel, stage and tunnel. Returns counts. |

### `shell_execute` contract

- **One line only.** Chain with `;` or `&&`. Use `shell_run_script` for multi-line logic.
- **Timeout:** up to 1800s; partial output on timeout (`timed_out=true`), late output via `shell_read`.
- **Output clipping:** above `max_output_chars` (max 2,000,000) the middle is replaced; `output_truncated=true`.
- **Commands that replace the shell** (`exit`, `exec`, `reboot`) never emit the marker.
- **Long jobs:** background + `shell_read(wait_seconds=…)`.
- **Concurrency:** one command per session; concurrent calls fail fast with a `busy` error.
- **Exit codes:** `posix` exact `$?`; `powershell` native `$LASTEXITCODE`/cmdlet failure (1); `cmd` `null`.

### `shell_run_script` contract

- `posix`: base64 piped through the detected decoder (`base64 -d`, `base64 -D`, `openssl base64 -d -A`) into `/bin/sh`.
- `powershell` / `cmd`: UTF-16LE base64 `powershell -NoProfile -NonInteractive -EncodedCommand`.
- Result omits the wire command, returns `script_chars`/`script_sha256`; audit stores a short label (or hash in hash mode).

### Network tool details

- **Port scan limits:** 256 targets, 2048 ports, 131,072 probes; target script stops at its internal
  deadline and returns partial results (`deadline_reached=true`). Banner read is sanitized and
  capped at 200 chars (passive read + `HEAD /` on common web ports).
- **Service labels:** built-in map for 60+ common ports (`ssh`, `microsoft-ds`, `rdp`, `mysql`,
  `redis`, `docker`, `elasticsearch`, `kubernetes-api`, …), `unknown` otherwise.
- **HTTP probe:** http/https only, URLs validated, redirects followed, TLS verification disabled,
  body preview capped, key headers only (`server`, `location`, `x-powered-by`, `content-type`,
  `x-frame-options`).
- **DNS:** `getaddrinfo` on the target; up to 64 names; ipv4/ipv6 lists and per-name errors.
- **Network map:** parses both `ip -o addr` and `ifconfig` fallbacks, `ip route`/`route -n`,
  `resolv.conf`, `/etc/hosts`, `ip neigh`/`arp -an`, `ss`/`netstat`; loopback/link-local ranges
  and ranges above 256 addresses are excluded from suggested scan targets.

Full guide: [docs/pivot-and-recon.md](docs/pivot-and-recon.md).

## Payload catalog

44 validated payload variants generated for the channel's current public endpoint (hostnames
only; no schemes, paths, quotes or spaces). Full command strings and notes:
[docs/payloads.md](docs/payloads.md).

| Family | Variants |
| --- | --- |
| POSIX TCP shells | `bash_dev_tcp`, `bash_proc_sub`, `bash_readline`, `nc_mkfifo`, `ncat_e`, `busybox_nc`, `telnet_mkfifo`, `socat`, `python3`, `python2`, `perl`, `php`, `ruby`, `node`, `lua` — reconnect loops: `bash_dev_tcp_reconnect`, `nc_mkfifo_reconnect`, `ncat_e_reconnect`, `busybox_nc_reconnect`, `telnet_mkfifo_reconnect`, `socat_reconnect`, `python3_reconnect`, `python2_reconnect`, `node_reconnect` |
| POSIX TLS shells | `python3_tls`, `socat_tls`, `ncat_tls`, `openssl_tls` (+ reconnect variants), `node_tls`, `php_tls`, `ruby_tls` |
| Windows TCP | `powershell`, `powershell_encoded`, `powershell_reconnect`, `powershell_encoded_reconnect`, `nc_exe` |
| Windows TLS | `powershell_tls`, `powershell_tls_encoded`, `powershell_tls_reconnect`, `powershell_tls_encoded_reconnect` |

**Defaults:** TCP returns `bash_dev_tcp`, `bash_dev_tcp_reconnect`, `nc_mkfifo`, `python3`,
`python3_reconnect`, `socat`, `powershell`, `powershell_encoded`; TLS returns `python3_tls`,
`python3_tls_reconnect`, `socat_tls`, `ncat_tls`, `openssl_tls`, `powershell_tls`,
`powershell_tls_encoded`.

Reconnect variants wrap the base command in `while :; do <cmd>; sleep 2; done` (POSIX) or
`while($true){ try { … } catch {}; … Start-Sleep -Seconds 3 }` (PowerShell). They target the same
host:port, so on Pro stable endpoints they return by themselves; on free tier the channel keeper
migration is what carries the shell across rotation.

## Transports and encryption

| | `transport="tcp"` | `transport="tls"` |
| --- | --- | --- |
| Public endpoint | `tcp://<random>.run.pinggy-free.link:<high port>` | `tls://<random>.run.pinggy-free.link:443` |
| Listener | Plain TCP on `127.0.0.1:<ephemeral>` | TLS 1.2+ listener with self-signed certificate |
| Target → Pinggy edge | Cleartext | TLS (terminated in the listener) |
| Pinggy edge → listener | Cleartext inside Pinggy's tunnel | Opaque TLS ciphertext |
| Compatible payloads | All `tcp` variants | `python3_tls`, `socat_tls`, `ncat_tls`, `openssl_tls`, `node_tls`, `php_tls`, `ruby_tls`, `powershell_tls` and encoded/reconnect forms |

Keeper migration supports both transports: for TLS the keeper wraps its connection with an
unverified TLS context and pumps bytes through pipes (never passing an `SSLSocket` directly to
`/bin/sh`).

### Free tier vs Pro

| | Free (anonymous) | Pro token |
| --- | --- | --- |
| Start | Instant | Token required |
| Lifetime | ~60 minutes | Unrestricted |
| TCP/TLS port | Random per SSH epoch | Reserved port available |
| Domain | Random | Persistent / custom |
| Auto-renew | **Zero-downtime migration** (second tunnel + keeper) | In-place tunnel renew; stable reserved endpoint |
| Live shell across renewal | Migrated automatically (POSIX + Python3 keeper; fallback reconnect loop otherwise) | Reconnect payloads return to the stable endpoint |
| Endpoint rotation | Yes, but live sessions are migrated | No with reserved port/domain |

Prefer `PINGGY_MCP_TOKEN_FILE` (0600 file) over the `PINGGY_MCP_TOKEN` env var; tokens are sent as
the SSH username as Pinggy requires and are redacted from events/logs.

## Deployment

### Docker Compose

```bash
docker compose up -d --build
curl -s http://127.0.0.1:8799/healthz
```

Included [`docker-compose.yml`](docker-compose.yml):

- service/image `evil-pinggy` (`veyronn/evil-pinggy:2.0.0`), non-root UID 1000;
- read-only root filesystem, `tmpfs` for `/tmp`, `cap_drop: ALL`, `no-new-privileges`, `init: true`;
- named volume for `/state`; port published on `127.0.0.1` only;
- `PINGGY_MCP_ALLOWED_HOSTS` preconfigured for `evil-pinggy` (legacy `pinggy-redteam` kept);
- built-in `HEALTHCHECK` against `/healthz`;
- commented examples for `PINGGY_MCP_HTTP_TOKEN_FILE` / `PINGGY_MCP_TOKEN_FILE` (mount secrets at
  `/run/secrets/...`).

### Sidecar in a compose network

```yaml
services:
  evil-pinggy:
    build: .
    image: veyronn/evil-pinggy:2.0.0
    container_name: evil-pinggy
    environment:
      PINGGY_MCP_STATE_DIR: /state
      PINGGY_MCP_TRANSPORT: streamable-http
      PINGGY_MCP_HOST: 0.0.0.0
      PINGGY_MCP_PORT: "8799"
      PINGGY_MCP_ALLOWED_HOSTS: "evil-pinggy:8799,evil-pinggy:*"
      PINGGY_MCP_HTTP_TOKEN_FILE: /run/secrets/http_token
      PINGGY_MCP_TRANSCRIPTS: "off"
      PINGGY_MCP_AUDIT_COMMAND_MODE: hash
    volumes:
      - evil-pinggy-state:/state
      - ./secrets:/run/secrets:ro
    read_only: true
    tmpfs:
      - /tmp:mode=1777,size=64m
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]

volumes:
  evil-pinggy-state:
```

Register `http://evil-pinggy:8799/mcp` with the bearer token header. Do not publish the port in
the sidecar layout.

### HTTP endpoints

| Path | Auth | Purpose |
| --- | --- | --- |
| `/mcp` | Bearer token when `PINGGY_MCP_HTTP_TOKEN`/`_FILE` is set | Streamable HTTP MCP endpoint |
| `/healthz` | None | Liveness probe: `{"status":"ok","service":"evil-pinggy","version":"2.0.0"}` |

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `EVIL_PINGGY_STATE_DIR` | `~/.local/state/evil-pinggy` | State, logs, sessions, loot, certs, findings, audit (`PINGGY_MCP_STATE_DIR` alias) |
| `PINGGY_MCP_TOKEN` | none | Pinggy Pro token (explicit `token` arg overrides) |
| `PINGGY_MCP_TOKEN_FILE` | none | File containing the Pinggy Pro token (0600 recommended; fallback when env unset) |
| `PINGGY_MCP_TRANSPORT` | `stdio` | `stdio` or `streamable-http` (aliases `http`, `streamable_http`) |
| `PINGGY_MCP_HOST` | `127.0.0.1` | HTTP bind address |
| `PINGGY_MCP_PORT` | `8799` | HTTP port |
| `PINGGY_MCP_ALLOWED_HOSTS` | none | Extra comma-separated `Host` values |
| `PINGGY_MCP_ALLOWED_ORIGINS` | none | Extra comma-separated `Origin` values |
| `PINGGY_MCP_HTTP_TOKEN` | none | Require `Authorization: Bearer <token>` on `/mcp` |
| `PINGGY_MCP_HTTP_TOKEN_FILE` | none | File containing the bearer token (fallback) |
| `PINGGY_MCP_AUDIT_HMAC_KEY` | none | HMAC-SHA256 key for new audit entries; verify needs the same key |
| `PINGGY_MCP_AUDIT_COMMAND_MODE` | `full` | `full` (command text) or `hash` (sha256 prefix + length only) |
| `PINGGY_MCP_TRANSCRIPTS` | `raw` | `raw` (sessions/<id>.raw) or `off` (no transcript files) |

CLI: `evil-pinggy --version`, `evil-pinggy --diagnose`; legacy alias `pinggy-redteam-mcp`.

## OPSEC hardening

`opsec_check()` grades the running instance; every warning/failure includes a recommendation:

| Check | What it inspects | Hardening |
| --- | --- | --- |
| `state_permissions` / `artifact_permissions` | state dir, audit, findings, listener key, sessions dir modes | `chmod 700` dirs, `chmod 600` files |
| `audit_chain` | chain integrity + keyed vs plain sha256 | set `PINGGY_MCP_AUDIT_HMAC_KEY` |
| `audit_commands` | command audit mode | `PINGGY_MCP_AUDIT_COMMAND_MODE=hash` |
| `transcripts` | raw transcripts enabled | `PINGGY_MCP_TRANSCRIPTS=off` |
| `http_exposure` | bind host, transport, bearer auth | loopback + token file or private network + TLS terminator |
| `pinggy_token` | env vs token file | `PINGGY_MCP_TOKEN_FILE` (0600), unset env token |
| `privileges` | UID | run unprivileged (container uses UID 1000) |
| `channel_renewal` | channels with `auto_renew=false` | enable auto-renew |
| `tunnel_health` | connecting tunnels in `error`, `auto_reconnect=false` | inspect logs, keep auto-reconnect |

Additional hardening practices:

- Use a dedicated state directory per engagement and delete/archive it at the end.
- In `hash` audit mode, executed command text never lands in `audit.jsonl`; findings/evidence are
  still recorded when you call `finding_add`.
- Keyed audit chains make offline recomputation useless without the key; keep the key outside the
  state directory and pass it via your secret manager (not in committed files).
- Keeper files on the target (`/tmp/.pgxkeeper_<channel>.*`) and pivot relays
  (`/tmp/.pgxpivot_<id>.py`) are engagement artifacts: clean them up (`pkill -f pgxkeeper_`,
  `pkill -f pgxpivot_`) as part of teardown.
- If the original payload is itself a `*_reconnect` loop, keeper migration will leave that old
  loop retrying the retired endpoint — start with a non-loop payload when you plan to rely on
  keeper migration, or kill the old loop target-side.

Full checklist: [docs/opsec.md](docs/opsec.md).

## State and artifacts

```text
~/.local/state/evil-pinggy/         # or $EVIL_PINGGY_STATE_DIR, mode 0700
├── audit.jsonl                     # hash-chained (optionally HMAC) audit trail, 0600
├── findings.jsonl                  # validated findings, 0600
├── known_hosts                     # isolated Pinggy host keys
├── certs/
│   ├── listener.crt                # self-signed TLS listener cert, 0600
│   └── listener.key                # private key, 0600
├── tunnels/<tunnel_id>.log         # raw SSH tunnel output, 0600
├── sessions/<session_id>.raw       # raw session transcript, 0600 (unless TRANSCRIPTS=off)
└── loot/                           # uploads, downloads, generated reports
```

## Security model

- **Loopback only:** shell listeners, staging servers, SOCKS5 proxies and pivot data listeners bind
  `127.0.0.1`; Pinggy is the sole ingress.
- **Pivot lane auth:** per-pivot random token; invalid handshakes rejected and counted in
  `rejected_lanes`; SOCKS destination hosts with whitespace/control characters rejected.
- **No local shell execution:** spawns only `ssh`, `openssl` and its own socket/HTTP servers;
  target commands, survey/network scripts, scans and relays go through the reverse shell.
- **DNS-rebinding protection** with loopback, `evil-pinggy:*`, legacy `pinggy-redteam:*` and
  explicit hosts/origins.
- **Optional bearer auth** on `/mcp` (env or token file, constant-time compare); `/healthz` open.
- **Hash-chained audit** of every privileged action including renewals, migrations, pivots, recon,
  findings and report generation; verifiable with `audit_verify()`; optional HMAC-SHA256 keying.
- **Least-privilege artifacts:** state dirs `0700`; audit, findings, logs, transcripts, reports and
  downloads `0600`; transcripts can be disabled.
- **Input validation:** ports, tokens, IP/CIDR whitelists, payload hostnames, scan targets/ports,
  DNS names, HTTP(S) URLs, SOCKS destination hosts, single-line commands.
- **Graceful shutdown:** SIGTERM/SIGINT run a cleanup thread that stops pivots, channels, stages and
  tunnels (including SSH process groups) before exiting with `128+signal`, preventing orphaned ssh
  processes when MCP clients or Docker stop the server.

## Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `tunnel failed to start: …` | Egress blocked, `ssh` missing, bad token | `pinggy_diagnostics()` / `--diagnose`; allow `free.pinggy.io:443` |
| Tunnel keeps `reconnecting` | Network down or transient spawn failure; supervisor retries forever | Check `tunnel_status` → `consecutive_failures`, `events`; recovers automatically |
| `renewal.mode: "migration_failed"` | Target could not reconnect to the replacement endpoint | Check `renewal.errors`; ensure python3/fallback tool on target; old tunnel is kept when alive |
| `renewal.mode: "failed"` | Replacement tunnel failed to publish | Check `tunnel_logs`; the old tunnel is kept |
| `pivot relay did not call back` | No `python3`, blocked egress to second tunnel, `/tmp` not writable | `auto_deploy=false` + run `deploy_script` manually to see stderr |
| `no target connected` | Rotated endpoint, blocked egress, TLS payload on TCP channel | `reverse_shell_status` → `endpoint_rotated`; regenerate payloads; match transport |
| `session … is closed and no reconnected target is alive` | Target dropped and no keeper/reconnect loop running | Deliver a `*_reconnect` payload or re-deliver after rotation |
| `multiple live sessions exist` | More than one target alive on the channel | Pick a `session_id` from `shell_sessions` |
| `survey returned no sections` | Wrong shell family or clipped output | Pass `shell="powershell"`/`"cmd"` on Windows; raise `timeout_seconds` |
| `port scan could not run` | No python3/python on target | Use pivot + external scanner or `shell_execute` |
| Stage URL shows a browser page | Pinggy HTTP screening for browsers | Use `curl`/`wget`/PowerShell |
| HTTP client gets `401` | Bearer token configured | Send `Authorization: Bearer <token>` (or token file value) |
| `opsec_check` reports warns/fails | Hardening gaps | Follow each check's `recommendation` |

More: [docs/troubleshooting.md](docs/troubleshooting.md).

## Limitations

- Pinggy SSH tunnels do not support UDP; the CLI-only UDP mode is not exposed.
- Free-tier migration needs an active shell session to push the keeper; with no sessions the
  endpoint rotates and fresh payloads are needed. A target without `python3` uses a reconnect-loop
  fallback (one new loop per renewal instead of a persistent keeper).
- Keeper migration restores the working directory only for a single POSIX target per channel;
  shell variables/background jobs are not carried across the new connection.
- Windows channels use a detached PowerShell reconnect payload per renewal (no keeper daemon);
  old loops should be cleaned target-side.
- Pro token channels renew the stable endpoint in place rather than migrating sessions; deliver
  `*_reconnect` payloads for automatic return.
- `auto_renew` depends on Pinggy printing an `expire in N minutes` notice; without it, SSH
  keepalive + `auto_reconnect` + manual `tunnel_renew`/`reverse_shell_renew` cover drops.
- `shell="cmd"` has no exit-code reporting; file transfer bridges through PowerShell.
- For `transport="tcp"`, Pinggy sees cleartext bytes at its edge; use `transport="tls"` when that
  matters.
- Tokens are passed as the SSH username and visible in the local process list for the tunnel's
  lifetime, as with any Pinggy SSH command; prefer token files over env vars.
- Hard-killing the MCP process with `SIGKILL` leaves detached ssh/keeper/relay processes until
  keepalive/cleanup; prefer `ops_teardown` or a normal shutdown (SIGTERM is handled gracefully).
- Pivot auto-deploy and Python-based recon require `python3` (scan/DNS/HTTP accept `python` too);
  pivot lanes bound concurrency to `lanes` (1–16).
- `shell_port_scan` is a threaded TCP connect scanner (no SYN/UDP/version detection beyond banners
  and HTTP HEAD elicitation); use the pivot for Nmap-class work.
- The audit chain is tamper-evident; use `PINGGY_MCP_AUDIT_HMAC_KEY` to make recomputation useless
  without the key and anchor `head_hash` externally for stronger guarantees.
- State is single-writer: one MCP process per state directory.
- HTTP transport has no TLS of its own; terminate TLS in front of it if it leaves loopback.

## Development

```bash
make install        # .venv + editable install with dev extras
make lint           # ruff check + ruff format --check
make test           # pytest (no network required)
make check          # lint + test
make build          # sdist + wheel
make docker-build
make smoke-pivot    # live Pinggy: survey, network tools, scan, SOCKS5 pivot, report
make smoke-migrate  # live Pinggy: free-tier keeper auto-migration twice
```

```bash
.venv/bin/python -m pytest -q                  # offline test suite
.venv/bin/python scripts/live_smoke.py tls     # library-level TLS reverse shell
.venv/bin/python scripts/reconnect_smoke.py    # kill tunnel, verify rotation + new session
.venv/bin/python scripts/mcp_smoke.py tcp      # MCP stdio full surface
.venv/bin/python scripts/mcp_http_smoke.py http://127.0.0.1:8799/mcp
.venv/bin/python scripts/pivot_smoke.py        # network recon + pivot + report + opsec
.venv/bin/python scripts/migrate_smoke.py      # free-tier zero-downtime migration
```

Project layout:

```text
src/evil_pinggy/
├── server.py      # FastMCP tools (44), HTTP gateway, CLI
├── channels.py    # listener + tunnel + free-tier keeper migration + watcher
├── tunnels.py     # Pinggy SSH supervisor, auto-renew, reconnects, endpoints
├── shells.py      # listeners, sessions, ring buffer, transfers, TLS context
├── payloads.py    # 44 validated payload templates incl. reconnect loops
├── pivots.py      # reverse SOCKS5h pivot endpoint + relay script
├── recon.py       # survey, network map, DNS, HTTP probe, port scan
├── reporting.py   # findings store + engagement report builder
├── staging.py     # single-file HTTPS staging server
├── opsec.py       # opsec self-check with graded recommendations
└── stores.py      # state paths, hash/HMAC-chained audit, helpers
```

## Documentation

- [docs/architecture.md](docs/architecture.md) — components, marker protocol, migration keeper, pivot data plane, audit chain
- [docs/resilience.md](docs/resilience.md) — free-tier migration, keeper protocol, auto-renew, auto-resume
- [docs/pivot-and-recon.md](docs/pivot-and-recon.md) — survey, network map, scan banners, DNS, HTTP probe, SOCKS5 pivot
- [docs/opsec.md](docs/opsec.md) — exposure model, keeper/relay cleanup, audit keying, token files, Docker hardening
- [docs/payloads.md](docs/payloads.md) — full 44-variant catalog and extension guide
- [docs/troubleshooting.md](docs/troubleshooting.md) — symptom → cause → fix
- [CONTRIBUTING.md](CONTRIBUTING.md) — development workflow and contribution rules
- [SECURITY.md](SECURITY.md) — vulnerability reporting and security model
- [CHANGELOG.md](CHANGELOG.md) — release history
- [llms.txt](llms.txt) — compact project brief for AI agents and indexes

## License

[MIT](LICENSE) © 2026 Veyronn Technologie.

---

<p align="center">
  <sub><strong>Evil Pinggy</strong> is built and maintained by <strong>Veyronn Technologie</strong>.<br>
  Use only on systems you own or are explicitly authorized to test.</sub>
</p>

`#evil-pinggy` `#red-team` `#mcp` `#reverse-shell` `#pinggy` `#socks5-pivot` `#post-exploitation` `#port-scanner` `#network-recon` `#c2` `#ai-agents` `#penetration-testing`
