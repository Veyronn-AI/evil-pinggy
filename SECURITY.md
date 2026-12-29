# Security policy

**Evil Pinggy** (`evil-pinggy`) is an offensive-security tool intended for **authorized**
engagements. We take the security of the tool itself seriously and welcome reports about defects in
this repository and its packaged artifacts.

## Supported versions

| Version | Supported |
| --- | --- |
| 2.0.x | Yes |
| 1.x | No |

## Reporting a vulnerability

Please report suspected vulnerabilities privately:

1. Open a **GitHub Security Advisory** on the repository (`Security` tab → `Report a
   vulnerability`), or use the private maintainer channel through which you obtained the code.
2. Do **not** open a public issue, pull request or discussion for an unpatched vulnerability.
3. Include:
   - affected version and commit;
   - transport and deployment mode (stdio, Streamable HTTP, Docker);
   - a minimal reproduction or proof of concept;
   - impact assessment and any suggested fix;
   - logs with tokens, endpoints and target data redacted.

We aim to acknowledge reports within 3 business days and provide a remediation plan or timeline
after triage. Please allow a reasonable disclosure window before publishing details.

## Scope

**In scope**

- The MCP server, tunnel supervisor, channel migration/keeper, shell listener/session engine,
  staging server, pivot endpoint/relay, recon scripts, audit chain, HTTP gateway, opsec checks and
  packaging in this repository.
- Local sandbox or self-hosted instances you control.

**Out of scope**

- The Pinggy service, network or dashboard (report to Pinggy instead).
- Third-party systems, targets or accounts — do not test them.
- Social engineering of maintainers or users.
- Denial of service from unbounded local resource consumption that requires the operator to
  intentionally run hostile commands against their own instance.

## Safe harbor

Good-faith research on your own instance is authorized. Do not exfiltrate data that is not yours,
do not disrupt third-party services, and stop testing if you encounter real user data. We will not
pursue legal action for research that follows this policy.

## Security model (summary)

- Shell listeners, staging servers, SOCKS5 proxies and pivot data listeners bind `127.0.0.1` only;
  Pinggy tunnels are the sole ingress.
- Pivot lanes must authenticate with a per-pivot random token; invalid handshakes are rejected and
  counted. `deploy_script` contains that token and must be handled as a secret.
- Channel keeper configs contain only endpoint host/port/tls (no token). Keeper daemons and pivot
  relays run as ordinary unprivileged target processes and are removed target-side during cleanup.
- The server executes only `ssh` and `openssl` locally; target commands, survey/network scripts,
  scans and relays go through the reverse shell. Targets, ports, DNS names, URLs and SOCKS hosts
  are strictly validated before use.
- HTTP transport enables DNS-rebinding protection and supports optional bearer-token auth via env
  or `PINGGY_MCP_HTTP_TOKEN_FILE`; `/healthz` is unauthenticated by design.
- Every privileged action is appended to a hash-chained `audit.jsonl`; set
  `PINGGY_MCP_AUDIT_HMAC_KEY` for HMAC-SHA256 keyed entries. `PINGGY_MCP_AUDIT_COMMAND_MODE=hash`
  stores command hashes instead of text; `PINGGY_MCP_TRANSCRIPTS=off` disables raw transcripts.
  `audit_verify` detects edits, reordering, truncation and missing keys.
- `opsec_check` grades state/artifact permissions, audit keying, command audit mode, transcripts,
  HTTP exposure/auth, token env vs file, UID, channel renewal and tunnel health.
- Pinggy Pro tokens appear in the local process list as SSH usernames (inherent to Pinggy SSH
  authentication); they are redacted from events and sanitized command logs. Prefer
  `PINGGY_MCP_TOKEN_FILE` over env vars.
- State directories are `0700`; audit logs, findings, certificates, transcripts, reports and
  downloads are `0600`. SIGTERM/SIGINT run orderly cleanup of processes and tunnels.

Details: [docs/opsec.md](docs/opsec.md), [docs/resilience.md](docs/resilience.md) and
[docs/architecture.md](docs/architecture.md).

## Legal use

Anyone running this software is responsible for obtaining written authorization before testing
any system. The maintainers do not condone unauthorized access or use outside the scope of an
engagement.
