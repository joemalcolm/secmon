# secmon

Security monitoring through asset **state** (protocol v2): sandboxed agents
push signed JSON snapshots over mTLS, and the server tracks every key as a
temporal span, derives liveness/TLS/canary/OS-EOL/CVE state, and emits
CloudEvents 1.0 alerts.

```
collectors (sh / JSONL) ─▶ secmon-agent (Landlock) ──mTLS──▶ secmon-server
                                │                             ├─ Plane 1: Ingress (:8443, write-only mTLS)
       logger ─▶ syslog / Axiom ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─▶├─ Plane 2: Read / HTML UI / SBOM / MCP (127.0.0.1:8080)
                                                              ├─ Plane 3: Admin CLI (0600 Unix socket)
                                                              └─ Push:    HTTP NDJSON CloudEvents (Standard Webhooks)
```

- Full specification: [docs/SPEC.md](docs/SPEC.md)
- Implementation & test milestones: [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md)
- Phase 2 container deployment: [docs/CONTAINERS.md](docs/CONTAINERS.md)

## Features

- **Strict 3-plane isolation & post-quantum mTLS:** direct **TLS 1.3** write-only ingress (`POST /v2/enrol`, `/v2/rotate`, `/v2/snapshot`, `/v2/canary`) enforcing CNSA 2.0-aligned hybrid post-quantum key exchange (`SecP384r1MLKEM1024`, no classical-only downgrade) with **ECDSA P-384** SHA-384-SPKI-pinned agent keys; group-scoped read-only API/UI/MCP plane; and local `0600` Unix socket admin plane (`secmon-server admin ...`).
- **Fail-closed collectors:** JSON Lines via `$SECMON_EMIT` (`secmon-agent emit`), rootless Linux Landlock sandboxing isolating collector child processes from `private_dir`, and platform collectors for **Linux**, **FreeBSD**, **illumos / SmartOS**, and **services**.
- **Base OS End-of-Support (EOL) tracking:** syncs `endoflife.date` feeds with server-authoritative `asset.support_tier` (`standard`, `lts`, `esm`, `elts`, `eus`) and `/etc/os-release` `SUPPORT_END` fallback, emitting `os_eol_soon` (default 90-day lead) and `os_eol`.
- **Normalized CVE & vulnerability matching:** async matching against OSV (`Debian`, `Ubuntu`, `npm`, `Go`), FreeBSD VuXML, SmartOS `pkgsrc`, and CISA KEV with CVSS v4.0/v3.1 scoring, OpenVEX triage, and deduplicated CVE sets per asset or per CVE.
- **Log pipeline canary verification:** query-out (Axiom APL), hardened UDP/TCP (RFC 6587)/TLS (RFC 5425) syslog with fixed-size in-memory ring buffer, and `POST /v2/canary`.
- **OpenAPI 3.1 Read API, Exports & Read-Only MCP:** `GET /v2/{summary,conditions,assets,events,vulns,diff,lists,openapi.json}`, CycloneDX 1.5 & SPDX 2.3 SBOM exports, formula-safe CSV exports, CSP-hardened HTML UI, and read-only MCP over stdio (`secmon-server mcp`) and `POST /v2/mcp`.
- **Retention & GC:** per-subject historical list ring (current + last 10 unique lists / 32 MiB) and 400-day state/event retention with automatic archival and pin cleanup.

## Quickstart

### Build from source

```sh
go build -o bin/ ./cmd/...
```

### Start the server

Generate an ECDSA P-384 server certificate (recommended per [SPEC.md §7.4 / D35](docs/SPEC.md)) or use ACME, then start `secmon-server`:

```sh
./bin/secmon-server \
  -db /var/lib/secmon/secmon.db \
  -policy /etc/secmon/policy.toml \
  -tls-cert /etc/secmon/server.crt \
  -tls-key /etc/secmon/server.key \
  -ingress-listen :8443 \
  -read-listen 127.0.0.1:8080 \
  -admin-sock /var/run/secmon/admin.sock \
  -eol-sync 24h
```

### Mint tokens via the local admin Unix socket

```sh
# One-time enrolment token with server-authoritative classification
./bin/secmon-server admin -sock /var/run/secmon/admin.sock enrol-token \
  -scope 'linux:dmi:*' -kind vm -profile system -lifecycle long -group web/prod

# Group-scoped read-only token for Read API, HTML UI, and MCP
./bin/secmon-server admin -sock /var/run/secmon/admin.sock read-token \
  -name ops-readonly -group 'web/*'
```

### Run the agent

```sh
# Inspect a single collector locally
./bin/secmon-agent run-collector --pretty collectors/linux/20-os

# Run against secmon-server (enrols on first run if enrol token is supplied;
# set rotate_every = "90d" in agent.toml for automatic ECDSA P-384 key rotation)
./bin/secmon-agent -config /etc/secmon/agent.toml

# Manually rotate the agent's mTLS keypair (crash-safe 2-phase POST /v2/rotate)
./bin/secmon-agent rotate -config /etc/secmon/agent.toml

# Install or upgrade secmon-agent & collectors from GitHub Releases (verifies SHA384SUMS, preserves keys/state)
./scripts/upgrade-agent.sh --version latest
```

## Testing

```sh
go vet ./...
go vet -tags=load ./test/load/...
go test -race -count=1 ./...
go test -v -count=1 -tags=load ./test/load/...
sh collectors/test/run_linux_tests.sh
sh collectors/test/run_freebsd_tests.sh
sh collectors/test/run_illumos_tests.sh
```

## Release Process

Releases are automated via GitHub Actions ([.github/workflows/release.yml](.github/workflows/release.yml)):

1. Ensure `main` is green on [CI](.github/workflows/ci.yml).
2. Create and push a semantic version tag:
   ```sh
   git tag -s v0.2.0 -m "Release v0.2.0"
   git push origin v0.2.0
   ```
3. GitHub Actions automatically:
   - Re-runs the full test gate (`go vet`, `-race` tests, `TS` security, `TR` E2E & load benchmark, and Linux/FreeBSD/illumos collector fixtures).
   - Cross-compiles reproducible `CGO_ENABLED=0` archives for `linux/{amd64,arm64}`, `freebsd/{amd64,arm64}`, and `illumos/amd64` with the tag stamped into `version`.
   - Generates `SHA384SUMS` and SLSA build provenance attestations (`gh attestation verify`).
   - Publishes the GitHub Release with auto-generated release notes (pre-release tags like `v0.2.0-rc1` are flagged as pre-releases automatically).
