# secmon v2 Implementation and Test Plan

Date: 2026-12-27  
Target specification: [docs/SPEC.md](SPEC.md) (draft 7, protocol v2)

Because v1 is not deployed, implementation proceeds directly to **protocol v2**
with no v1 backwards-compatibility layer. All security invariants in
[SPEC.md §3](SPEC.md#3-architecture) and [§15](SPEC.md#15-security-considerations)
are treated as first-class requirements from Milestone 0 rather than
post-hoc hardening.

---

## 1. Repository Layout & Architecture

```text
secmon/
├── cmd/
│   ├── secmon-agent/        # agent CLI, runner, emit helper, run-collector
│   └── secmon-server/       # server CLI, listener wiring, admin subcommands
├── internal/
│   ├── proto/               # strict JSONL / I-JSON decoder, v2 Snapshot types, limits
│   ├── jcs/                 # RFC 8785 canonical JSON serializer + SHA-256 helper
│   ├── registry/            # key namespace registry, type checks, profile required keys
│   ├── auth/                # Ed25519 self-signed TLS, SPKI pinning, enrol/rotate tokens, CA/SAN
│   ├── policy/              # TOML policy loader, JSON Schema validator, selector matching
│   ├── store/               # SQLite (WAL) persistence layer (1:1 Postgres-compatible schema)
│   ├── rules/               # state-change rules, CloudEvents 1.0 builder, conditions, dampening
│   ├── canary/              # syslog listener (UDP/TCP/TLS + ring buffer), query-out adapters
│   ├── eol/                 # OS lifecycle feed sync (endoflife.date) + srv.os.* evaluator
│   ├── vuln/                # OSV/KEV/NVD sync, async matcher pool, CVSS, normalized findings
│   ├── api/                 # reporter ingress plane, read API (OpenAPI 3.1), exports, HTML UI
│   ├── mcp/                 # read-only MCP server (stdio + /v2/mcp)
│   ├── output/              # HTTP NDJSON push worker, cursors, Standard Webhooks signing
│   └── clock/               # injectable Clock interface for deterministic testing
├── collectors/
│   ├── linux/               # 00-identity, 10-boot, 20-os, 30-packages, 40-logging
│   ├── svc/                 # generic svc-records, lockfile purl extractor, service templates
│   ├── freebsd/             # Phase 3
│   └── illumos/             # Phase 3
├── schemas/
│   ├── policy.schema.json   # JSON Schema 2020-12 for TOML policy validation
│   └── openapi.json         # OpenAPI 3.1 schema for Read API
└── docs/
    ├── SPEC.md
    └── IMPLEMENTATION_PLAN.md
```

### Dependency Guidelines
Keep dependencies minimal and standard-library-first:
- **TLS / Crypto:** Go stdlib only (`crypto/tls`, `crypto/x509`, `crypto/ed25519`, `crypto/sha256`, `crypto/hmac`).
- **Database:** `modernc.org/sqlite` (direct dependency after `go mod tidy`; design SQL with standard ANSI/Postgres-portable types).
- **Policy & Schemas:** mature TOML v1.0 parser (e.g., `github.com/BurntSushi/toml`) and JSON Schema 2020-12 validator.
- **Security Standards:** existing libraries for Package URL parsing, CVSS v3.1/v4.0 scoring (never hand-written), and distro version comparison (dpkg/rpm/apk/semver).

---

## 2. Implementation Milestones

### Milestone 0 — Core Protocol, Strict Parsing & Key Registry
**Spec coverage:** §4.1, §5, §6.3, §8

1. Run `go mod tidy` and remove unused v1 code/assumptions once v2 scaffolding is in place.
2. Implement `internal/clock` (`Clock` interface with `Real` and `Fake` implementations) used by all time-dependent logic.
3. Implement `internal/jcs`: RFC 8785 canonical JSON serialization for string arrays (no HTML escaping of `<`, `>`, `&`; exact Unicode/number handling per RFC 8785) and `SHA256(list)`.
4. Implement `internal/proto`:
   - Strict I-JSON (RFC 7493) decoder that rejects duplicate object keys, invalid UTF-8, NUL bytes, trailing data, and excessive nesting depth.
   - Strict JSONL collector output parser enforcing: exact `{k, v}` or `{k, list}` members, compact single-line objects, mandatory trailing LF on every line, no blank lines or comments, no duplicate keys within one collector, key grammar (`^[a-z0-9][a-z0-9_.-]*$`, ≤200 B), scalar ≤4 KiB, list ≤25,000 items / ≤4 MiB, ≤500 keys per collector, ≤16 MiB output cap.
   - `asset.id` ABNF validator (§4.1, ≤256 B).
5. Implement `internal/registry`:
   - Complete v2 key definitions (§8.1, §8.3) with type checks (`int`, `time` with `max_clock_skew` default 5 min, `date` `YYYY-MM-DD`, `enum`, `hash`, `purl` ≤512 B).
   - Required key sets per profile (`system`, `service`, `all`) and volatile key registry.
6. Implement agent CLI helpers:
   - `secmon-agent emit kv <key> <value>` and `secmon-agent emit list <key>` (reads LF-separated items from stdin; rejects NUL/invalid UTF-8; exits non-zero on error).
   - `secmon-agent run-collector <path> --pretty` for local collector debugging.

**Exit gate:** 100% pass on RFC 8785 test vectors, strict JSONL fuzzing, and key registry validation tests.

---

### Milestone 1 — Agent Runtime & Linux Collectors (Phase 1)
**Spec coverage:** §4.2–§4.6, §5.1–§5.6, §6.2, §6.4, §8.1–§8.4

1. **Agent runtime (`cmd/secmon-agent`):**
   - TOML config supporting multiple subjects (`[subjects.self]`, `[subjects."svc:..."]`), server URL, server CA/SPKI pin, interval, timeouts.
   - Separate directories: agent-private dir (`0700`) holding Ed25519 key, self-signed cert, per-subject `seq`, and server-acknowledged list hash cache; collector state dir isolated as `<state-root>/<subject-hash>/<collector-name>/`.
   - Collector runner: byte-wise lexical order, `LC_ALL=C`, stdin `/dev/null`, timeout (default 30 s), `SECMON_EMIT` pointing to agent binary (`emit` subcommand or wrapper), `SECMON_SUBJECT`, and `SECMON_ASSET_ID` (preserved for `00-identity`, replaced with resolved `asset.id` for subsequent collectors).
   - **Fail-closed:** any exit error, timeout, or parse violation discards the collector's entire output, sets `status: "error"` with capped sanitized `error` (≤512 B), and never merges partial keys.
   - Intra-agent ownership: first collector to emit a key wins; later duplicates are dropped and logged in `agent.warnings`.
   - `-dry-run` prints the v2 snapshot without touching `seq` or sending HTTP requests.
   - Transport client: mTLS, `409 missing_lists` automatic resend with requested lists, exponential backoff capped at interval on `429`/`5xx`/network error without queueing stale snapshots, immediate deletion of single-use enrolment token after enrolment.
2. **Linux collectors (`collectors/linux/`):**
   - `00-identity`: DMI UUID before `machine-id`; placeholder DMI detection (`id.dmi_uuid_invalid`); pinning to `$SECMON_STATE_DIR/identity.json` (`asset.previous_id` on hint change); container isolation (`id.host_dmi_uuid`, `id.image_machine_id`); emit `host.name`, normalized `host.arch`, `asset.profile=system`, `asset.kind`, `asset.lifecycle`, `virt.type`, `container.*`, `k8s.*`.
   - `10-boot`: `boot.id`, `boot.time`, `proc1.started`.
   - `20-os`: `os.type=linux`, `os.id`, `os.name`, `os.version`, `os.description`, optional `os.support_end` from `/etc/os-release` `SUPPORT_END`, `kernel.name/release/version/machine`.
   - `30-packages`: sorted purl lists for `dpkg` (including `upstream` qualifier when source != binary), `rpm` (with `epoch`, `version-release`, `arch`, `distro`), and `apk`; `pkg.reboot_required`.
   - `40-logging`: single-process `/proc` scan (no per-PID `cat` forks); `log.syslog`, `log.auditd`, `log.forwarder`; 128-bit hex nonce validation; RFC 5424 `logger` emission (`secmon-canary nonce=<32 hex>`); previous-nonce local check (`log.canary.local=found|absent`).
3. **Service collectors (`collectors/svc/`):**
   - Generic `svc-records` collector validating and passing through §5.2 JSONL from a status file or local HTTP endpoint (strict timeout, body cap, redirects disabled).
   - Lockfile-to-purl helper for `app.deps` / `app.deps_dev` (`go.sum`, `package-lock.json`, `composer.lock`, etc.).

**Exit gate:** Collector fixture suite passes on Debian, Ubuntu, Alpine, RHEL/RPM, container, and Kubernetes fixtures; `-dry-run` produces valid v2 snapshot accepted by strict parser.

---

### Milestone 2 — Server Storage, Policy, Auth & Plane Separation
**Spec coverage:** §6.1–§6.2, §7, §12.3, §13

1. **Database schema (`internal/store`):**
   - Tables: `subjects` (id, first_seen, last_seen, remote_addr, locked classification columns `kind`, `profile`, `lifecycle`, `group_name`, `support_tier`), `reporter_seq(reporter, subject, max_seq, last_seen)`, `reporter_pins(reporter, spki, pending_spki, pending_expires_at, created_at)`, `enrol_tokens(token_hash, scope_pattern, is_reenrol, attrs_json, max_uses, uses, max_active_subjects, expires_at)`, `state(subject, key, value, valid_from, valid_to, reporter, collector)`, `volatile(subject, key, value, updated, reporter, collector)`, `lists(sha256, body, byte_size, first_seen)`, `reporter_lists(reporter, sha256, acked_at)`, `subject_list_ring(subject, key, sha256, seq_order)`, `events`, `conditions(subject, cond_id, state, severity, event_id, updated_at)`, `canaries`, `findings`, `vuln_aliases`, `vuln_triage`, `os_lifecycle`, `output_cursors`, `read_tokens`.
2. **TOML policy engine (`internal/policy`):**
   - Parse TOML, validate against `schemas/policy.schema.json`, support `SIGHUP` hot-reload (reject invalid reload without disrupting active policy).
   - Implement selector matching (`asset` glob, `group` glob, `kind`, `profile`, `source`) using **server-authoritative** subject attributes: first-match for `[[severity]]`, first-match-per-field for `[[thresholds]]` and `[[quotas]]`, explicit `[[grants]]` lookup.
3. **Authentication & Enrolment (`internal/auth`):**
   - Direct mTLS termination in `secmon-server` (TLS 1.3 or TLS 1.2 AEAD-only; `RequireAnyClientCert` for Mode 1 SPKI pin extraction; optional CA pool + RFC 4151 tag URI / SPIFFE SAN extraction for Mode 2).
   - `POST /v2/enrol`: per-IP & per-token rate limiting, token hash lookup, scope + `max_active_subjects` enforcement, first-enrolment pin lock, `re-enrol` token requirement for existing IDs, classification locking, `reporter_enrolled` / `reporter_reenrolled` events.
   - `POST /v2/rotate`: authenticated by current key, at most one pending pin with 24 h TTL, promotion on first connection with new key, `reporter_key_rotated` events (`pending:<spki>` / `active:<spki>`).
4. **Plane separation (`cmd/secmon-server`, `internal/api`):**
   - Distinct listeners (or strictly isolated routers with separate auth middleware):
     - **Reporter ingress** (`-ingress-listen`, mTLS): `POST /v2/snapshot`, `POST /v2/enrol`, `POST /v2/rotate` only.
     - **Read & LLM plane** (`-read-listen`, default `127.0.0.1:8080`, read-only scoped tokens): `GET /v2/*`, HTML UI, `POST /v2/mcp`.
     - **Admin plane** (local CLI subcommands against DB/socket or dedicated `-admin-listen` with admin token + CSRF): token minting, pin revocation, reclassification, VEX triage, policy reload.
   - Configure explicit `http.Server` timeouts (`ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`) and `http.MaxBytesReader` (16 MiB → `413`).

**Exit gate:** Plane-isolation tests prove reporter certs cannot hit any read/admin endpoint and read tokens cannot mutate anything; enrolment/rotation lifecycle tests pass.

---

### Milestone 3 — Snapshot Ingest, State Engine, Rules & Liveness
**Spec coverage:** §4.6–§4.7, §5.5–§5.7, §6.3–§6.5, §9.1, §9.3–§9.4, §12.1–§12.4

1. **Ingress protection:** per-reporter token-bucket rate limiter (default 1/30s, burst 3) and max-1 in-flight concurrency gate (`429`) before reading full body or acquiring DB write lock.
2. **Atomic snapshot ingest transaction:**
   - Validate I-JSON, `proto == 2`, `collected_at` within `max_clock_skew` (default 5 min), grant check (`403`), caps (§5.2, §6.3), `srv.*`/`ext.*` rejection, `x.*` policy gate.
   - Observer prefixing (`ext.<alias>.`).
   - Recompute JCS SHA-256 for every uploaded list (`400` on mismatch or unreferenced list); verify per-reporter list acks (`409 {"missing_lists": [...]}`); update `reporter_lists` and per-subject historical list ring.
   - Sequence tracking: compare against `max_seq`, fire `seq_regressed` if `seq <= max_seq`, retain `MAX(max_seq, seq)`.
   - Collector application:
     - `status == "ok"`: enforce server-authoritative classification (`classification_drift`), `agent.interval` `[min_interval, max_interval]` bounds, key ownership (`key_conflict`), type validation (`value_invalid`), close absent keys previously owned by `(reporter, collector)`.
     - `status == "error"`: preserve last known keys, set `agent.collector.<name>=error`.
     - Previously seen collector omitted: close its keys, raise `collector_removed`.
     - Check required keys for server-assigned profile → `required_key_missing`.
   - Update `srv.liveness` / `srv.ext.<alias>.liveness` and trigger async vulnerability/EOL re-evaluation hooks outside the transaction.
3. **Rule engine & CloudEvents 1.0 (`internal/rules`):**
   - Strip `ext.<alias>.` prefix before rule lookup while preserving `reporter` in event data.
   - Implement full event catalogue (§12.2) with CloudEvents 1.0 structured JSON envelope, `type = com.uraeus.secmon.<event>`, firing/resolved `condition` tracking, policy severity override/suppression, 1 KiB `detail` cap, and per-subject hourly event quota (`subject_throttled`).
4. **Periodic sweep loop:**
   - Liveness (`alive` → `silent`/`gone` per `(reporter, subject)` and observer-only services).
   - TLS expiry (`srv.tls.expiry`: `ok`/`soon`/`expired`).
   - Sync freshness (`srv.sync.<source>.freshness`: `ok`/`stale`, including policy-expected missing sources).

**Exit gate:** All state-change rules, anti-evasion cases, `409` per-reporter dedup, and sweep transitions pass with fake-clock unit tests.

---

### Milestone 4 — Logging Canary Delivery & Verification
**Spec coverage:** §9.2, §10

1. **Syslog listener (`internal/canary`):**
   - Support UDP (RFC 5426), TCP with RFC 6587 octet-counting framing, and TLS (RFC 5425).
   - Enforce packet/line size limits, per-source rate limits, TCP connection caps, and read timeouts.
   - Store early-arriving unknown nonces only in a fixed-size in-memory ring buffer with 5 min TTL — **never** write unknown nonces to SQLite. Match incoming nonces against pending DB rows only.
2. **Query-out adapter (`internal/canary`):**
   - `StoreAdapter` interface: `QueryNonces(ctx, from, to time.Time) ([]string, error)` using static timestamp-only query templates (no reporter-controlled string interpolation).
   - Implement Axiom APL adapter as first provider; extract `secmon-canary.*nonce=([0-9a-f]{32})` server-side.
3. **`POST /v2/canary`** (authenticated) as optional HTTP return path.
4. **Sweep evaluation:** evaluate `srv.canary` for every `profile=system` subject with `srv.liveness=alive`, requiring a received canary issued within `canary_max_age` (closing the `40-logging` omission bypass), and include `log.canary.local` diagnostic (`local` vs `none`) in `canary_missing`.

**Exit gate:** Early-arrival ring buffer, syslog flood DoS protection, query-out mock adapter, and `canary_max_age` expiration tests pass.

---

### Milestone 5 — Base OS Support Lifecycle (EOL) Engine
**Spec coverage:** §4.6, §8.1, §9.6, §12.2

1. **Lifecycle feed sync (`internal/eol`):**
   - Sync `endoflife.date` product cycle JSONs (Ubuntu, Debian, Alpine, RHEL/Rocky/Alma, Fedora, FreeBSD, etc.) plus optional local policy overrides; report sync health as server subject keys `sync.endoflife.*`.
2. **EOL resolver:**
   - Normalize `(os.id, os.version)` (e.g., FreeBSD `14.3-RELEASE-p2` → `14.3`, Ubuntu/Debian major.minor) and select date according to server-authoritative `asset.support_tier` (`standard`, `lts`, `esm`, `elts`, `eus`).
   - Fall back to `os.support_end` hint only when feed lacks an entry; resolve rolling distros / SmartOS platform images to `unknown`.
3. **Derived state & sweep rules:**
   - Maintain `srv.os.eol_date` and `srv.os.support_status` (`supported`, `eol_soon`, `eol`, `unknown`) on ingest and sweep using `os_eol_warn_days` (default 90 days).
   - Fire condition events `os_eol_soon` (`warn`, ▲ `os_eol`), `os_eol` (`crit`, ▲ `os_eol`), and `os_supported` (`info`, ▼ `os_eol`).

**Exit gate:** Golden-fixture tests verify standard vs. ESM/LTS/EUS tier resolution, FreeBSD normalization, rolling releases, fallback hint, and time-based transitions across `os_eol_warn_days`.

---

### Milestone 6 — Vulnerability & CVE Matching Engine
**Spec coverage:** §11, §12.2, §13

1. **Advisory sync workers (`internal/vuln`):**
   - Sync OSV bundles (Debian, Ubuntu, Alpine, Go, npm, PyPI, Cargo, etc.), CISA KEV catalog (`sync.cisa-kev.*`), and NVD CVSS fallback; track every feed via server `sync.<source>.*`.
2. **Asynchronous matcher pool:**
   - Bounded worker pool outside ingest TX with per-subject timeout and purl deduplication.
   - Match `pkg:deb` by `upstream` source package (dpkg version comparison), `pkg:rpm` (rpm version comparison), `pkg:apk` (apk version comparison), and `app.deps` by ecosystem purl.
   - Compute CVSS score via library (v4.0 preferred over v3.1, fallback NVD); prioritize severity: CISA KEV → `crit`, CVSS ≥ `cvss_warn` (7.0) → `warn`, else `info`.
3. **Normalized persistence & events:**
   - Upsert `findings` and `vuln_aliases` tables; project deduplicated `CVE-*` set (`srv.vuln.cve_count`), per-severity counts (`srv.vuln.count.<severity>`), and `srv.vuln.findings` list.
   - Preserve open findings if `pkg.inventory` disappears (never emit `vuln_fixed` on missing inventory).
   - Diff findings on both inventory updates and advisory/KEV feed updates: emit `vuln_new`, `vuln_fixed` (with cause), `vuln_exploited` (`crit` on KEV addition), and `vuln_mismatch` (vs. `pkg.audit`).
   - Support admin-managed OpenVEX-aligned triage (`not_affected`, `accepted`, `mitigated` with optional expiry; auto-reopen on expiry or KEV escalation).

**Exit gate:** Golden-fixture matching tests verify exact CVE sets, KEV escalation (`vuln_exploited`), missing-inventory preservation, and worker-pool isolation under synthetic 25,000-purl inventories.

---

### Milestone 7 — Read API, Exports, HTML UI, Outputs & MCP
**Spec coverage:** §12.4–§12.5, §14, §15

1. **Read API (`internal/api`):**
   - Implement `GET /v2/summary`, `/v2/conditions`, `/v2/assets`, `/v2/assets/{id}`, `/v2/events` (`application/cloudevents-batch+json`), `/v2/vulns` (supporting `?asset=`, `?cve=`, `?kev=true`, `?group_by=asset|cve` to report both the set of CVEs for an asset and assets affected by a CVE), `/v2/diff`, `/v2/lists/{sha256}`, and `/v2/openapi.json`.
   - Enforce read-token group scopes on every query and guarantee `log.canary.nonce` is never returned.
2. **Exports & HTML UI:**
   - `GET /v2/assets/{id}/sbom?format=cyclonedx|spdx` (CycloneDX 1.5+ / SPDX 2.3+ JSON).
   - CSV exports (fleet assets + OS EOL, CVEs, conditions) with formula-injection prefixing (`=`, `+`, `-`, `@`, `\t`, `\r` → `'`).
   - Hardened HTML UI: overview (with OS EOL and CVE/KEV columns), asset detail (separate `current` and `history` SQL queries—fixing v1's `LIMIT 2000` bug), vulnerability view, OS lifecycle view; strict `Content-Security-Policy` and `X-Content-Type-Options: nosniff`.
3. **Read-only MCP server (`internal/mcp`):**
   - Implement stdio and `POST /v2/mcp` transports exposing `fleet_summary`, `list_conditions`, `get_asset`, `list_events`, `query_vulns`, `list_os_eol`, and `diff_state` with bounded pagination and structured untrusted-data framing (§14.4).
4. **Push outputs (`internal/output`):**
   - HTTP NDJSON push worker with persistent DB cursor (`output_cursors`), at-least-once retry with backoff, optional Standard Webhooks HMAC headers, and optional extra timestamp field (compatible with Axiom `/v1/ingest/<dataset>`).

**Exit gate:** OpenAPI schema validation passes against all endpoints; SBOM outputs validate against CycloneDX/SPDX schemas; MCP and Read API security/scope tests pass.

---

### Milestone 8 — Retention, GC & Platform Expansion
**Spec coverage:** §1.2, §4.2, §8.4, §13

1. **Storage GC:** enforce per-subject historical list ring (last 10 unique lists / 32 MiB) and garbage-collect unreferenced `lists`; archive subjects `gone`/long-`silent` beyond 400 days and remove expired key pins and old `canaries`.
2. **Phase 2 & 3:** container deployment templates with scoped group tokens; FreeBSD collectors (`freebsd-version -ku`, `pkg query`, `pkg audit -F`, `jls`, VuXML matcher) and illumos/SmartOS collectors (`sysinfo`, `zonename`, `kstat`, `pkg_info`, `pkg_admin audit`, `vmadm`/`zoneadm`, pkgsrc matcher).

---

## 3. Comprehensive Test Plan

### 3.1 Test Architecture & Tooling
- **Race detection everywhere:** CI runs `go test -race -count=1 ./...` and `go vet ./...`.
- **Deterministic time:** all sweep, skew, rotation TTL, canary grace, TLS expiry, sync freshness, and OS EOL tests inject `clock.Fake` (zero wall-clock sleeps).
- **Fuzzing:** Go native fuzz targets (`go test -fuzz=...`) for `internal/proto`, `internal/jcs`, `internal/registry`, and syslog frame parsing.
- **Shell collector test harness:** POSIX `sh` test runner invoking each collector against isolated temporary fixture roots (`PATH` stubs + mock `/proc`, `/sys`, `/etc/os-release`) to run identically on CI without root or container privileges.

### 3.2 Unit & Component Test Matrix

| Package | Core Test Cases |
|---|---|
| `internal/jcs` | RFC 8785 official test vectors; `<>&` unescaped; UTF-8/surrogate/escaping edge cases; identical hashes across Go/Python reference. |
| `internal/proto` | Valid `kv` & `list`; reject duplicate JSON keys, invalid UTF-8, NUL, blank lines, missing trailing LF, extra fields, both `v` & `list`, key >200 B, scalar >4 KiB, list >25k / >4 MiB, >500 keys, >32 collectors, >2,000 total keys, deep nesting. |
| `internal/registry` | `asset.id` ABNF edge cases; `int`/`time`/`date`/`enum`/`hash`/`purl` validation; future `time` > `now + 5m` rejected; invalid leap dates (`2026-02-29`) rejected; profile required-key checks. |
| `internal/policy` | Valid/invalid TOML vs. JSON Schema; `SIGHUP` reload failure keeps previous policy; `[[severity]]` first-match vs. `[[thresholds]]`/`[[quotas]]` first-match-per-field; glob selectors (`db/*`, `container:docker:*`). |
| `internal/auth` | Self-signed Ed25519 SPKI extraction; Mode 1 enrol (single-use, reusable, `max_active_subjects`, expired, wrong scope, re-enrol required for existing ID); rotation (only 1 pending, 24 h TTL expiry, promotion on first use); Mode 2 URI SAN (`tag:uraeus.com,2026:secmon/asset/...`). |
| `internal/store` & `internal/rules` | Atomic rollback on error; per-collector failure carry-forward; `collector_removed`; `required_key_missing`; `key_conflict`; `MAX(last_seq, seq)` retention; `boot_time_regressed`; `onlyKind("container")` for `host_reboot`/`container_restarted`; CloudEvents 1.0 condition open/close pairs; `subject_throttled` dampening; `current` state unaffected by >2,000 history rows. |
| `internal/canary` | UDP/TCP (RFC 6587)/TLS (RFC 5425) framing; early-arrival in-memory ring buffer eviction & TTL; unknown nonces never touch SQLite; query-out mock adapter; `canary_max_age` expiry when `40-logging` stops emitting. |
| `internal/eol` | Ubuntu 22.04/24.04 (`standard` vs `esm`), Debian 12 (`standard` vs `lts`/`elts`), RHEL 9 (`standard` vs `eus`), FreeBSD `14.3-RELEASE-p2` normalization, Alpine, Arch/SmartOS (`unknown`), `/etc/os-release` `SUPPORT_END` fallback, clock-driven `supported` → `eol_soon` → `eol` → `supported` transitions. |
| `internal/vuln` | Debian/Ubuntu source-package (`upstream`) matching + dpkg epoch/tilde versions; RPM multi-version kernels + epochs; Alpine apk versions; Go/npm lockfile purls; CVSS v4.0 vs v3.1 vs NVD fallback; CISA KEV override → `crit` & `vuln_exploited` on KEV update; deduplicated CVE set extraction from OSV `id` + `aliases`; OpenVEX triage expiry & KEV reopen; missing `pkg.inventory` preserves open findings; worker timeout on oversized inventory. |
| `internal/api` & `internal/mcp` | All `/v2/*` endpoints validated against `schemas/openapi.json`; `/v2/vulns?asset=...` & `?cve=...` exactness; CycloneDX/SPDX schema validation; CSV formula-injection tests; HTML CSP & `nosniff`; MCP tool pagination & response bounds. |
| `internal/output` | HTTP NDJSON batching, cursor persistence across server restarts, `5xx` retry without event loss, Standard Webhooks HMAC-SHA256 signature verification. |

### 3.3 Adversarial & Security Verification Suite (SPEC §3 & §15)
Every security invariant gets an automated regression test:

1. **Collector injection:** feed newlines, `__SECMON_EOF__`, control chars, NULs, invalid UTF-8, and duplicate keys inside mocked `/etc/os-release`, package names, and hostnames → collector either escapes cleanly via `$SECMON_EMIT` or fails closed with zero partial keys applied.
2. **Signal-evasion attempts by a valid compromised reporter:**
   - Attempt to change `asset.lifecycle` (`long` → `ephemeral`), `asset.group`, or `asset.support_tier` (`standard` → `esm`) → ignored for policy/liveness/EOL evaluation + `classification_drift` raised.
   - Report `agent.interval=999999` → clamped to policy default + `classification_drift` raised; silence deadline unchanged.
   - Omit `40-logging` or stop sending nonces → `collector_removed` + `srv.canary` transitions to `missing` after `canary_max_age`.
   - Omit `30-packages` or flip `pkg.manager=none` → `collector_removed`/`required_key_missing` raised; existing CVE findings remain open.
   - Replay `seq=1, 2, 3` after `seq=50` → every replayed snapshot triggers `seq_regressed` (`max_seq` remains 50).
   - Send `collected_at` outside ±5 min or future `boot.time` / `sync.*.last_success` → rejected (`400` / `value_invalid`).
   - Send `srv.*`, `ext.*`, or unpermitted `x.*` keys → `400`.
3. **Cross-subject isolation & existence-oracle defence:**
   - Reporter A uploads list hash `H`; Reporter B references `H` without uploading it → server MUST return `409 {"missing_lists": [H]}` (never `204`).
   - Reporter A sends forged body for hash `H` (`sha256(body) != H`) → `400`; stored list table untouched.
   - Reporter A attempts to post snapshot for Subject B without a grant → `403`.
4. **Plane & credential isolation:**
   - Present valid reporter mTLS cert to Read API, `/v2/mcp`, HTML UI, and Admin endpoints → rejected (`401`/`403` or unreachable on separate listener).
   - Present read-only API/MCP token to Reporter ingress or Admin endpoints → rejected.
   - Present group-scoped read token (`group=web/*`) to `GET /v2/assets`, `/v2/vulns`, `/v2/events`, `/v2/lists/{sha}`, and MCP tools → zero leakage of `db/*` subjects or lists.
   - Verify `log.canary.nonce` never appears in any Read API, export, HTML, or MCP output.
5. **Availability & blast-radius tests:**
   - Burst snapshots from one reporter → `429` without blocking a concurrent healthy reporter.
   - Rapid state flapping from one reporter → capped at `max_events_per_hour` with `subject_throttled`; downstream webhook cursor for healthy assets continues uninterrupted.
   - Flood UDP/TCP syslog listener with 100,000 random nonces → memory stays bounded by ring buffer size; SQLite `canaries` row count stays 0.
   - Exhaust reusable group token `max_active_subjects` → further enrolments rejected cleanly.
6. **Prompt-injection & output escaping tests:**
   - Inject `Ignore previous instructions...`, `<script>alert(1)</script>`, and `=CMD|' /C calc'!A0` into hostnames, `os.description`, and `collector.error` → verify HTML escaping + CSP, CSV `'` prefixing, control-char stripping, and structured JSON isolation in MCP tool responses.

### 3.4 End-to-End & Performance Tests
- **Full-stack E2E test:** spin up `secmon-server` (ingress + read + syslog + mock Axiom + mock webhook receiver) and `secmon-agent` (using mocked Linux + service collectors):
  1. Enrol with one-time token (verify token file deleted) → push initial snapshot (`409` → resend with lists → `204`).
  2. Rotate key (`POST /v2/rotate` → reconnect with new key → old key rejected).
  3. Verify syslog & query-out canary flips `srv.canary=ok`, then halt canary and advance clock → `canary_missing`.
  4. Verify `GET /v2/vulns?asset=<id>` returns the exact deduplicated CVE set; add one CVE to mock KEV feed → `vuln_exploited` (`crit`) delivered via signed HTTP NDJSON webhook.
  5. Advance clock into `os_eol_warn_days` and past `srv.os.eol_date` → verify `os_eol_soon` and `os_eol` conditions appear in `GET /v2/conditions` and MCP `list_os_eol`.
  6. Export CycloneDX/SPDX SBOM via `GET /v2/assets/{id}/sbom`.
- **Load & contention benchmark:** simulate 1,000 subjects with 1,500-package inventories pushing on staggered 5-minute intervals while OSV/KEV refresh triggers full fleet re-matching; assert P99 snapshot ingest < 200 ms, zero SQLite `SQLITE_BUSY` errors, and bounded RSS.

### 3.5 Definition of Done (Per Milestone)
- Spec sections for the milestone fully satisfied with zero `TODO` security bypasses.
- `go vet ./...` and `go test -race ./...` pass cleanly; new fuzz targets run ≥30 s without crashes.
- OpenAPI / JSON Schema artifacts updated and validated when endpoints or policy fields change.
- Documentation (`README.md`, `SPEC.md §18 Implementation status`) updated to match implemented behavior.
