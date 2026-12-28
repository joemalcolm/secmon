# secmon v2 Implementation and Test Plan

Date: 2026-12-28  
Target specification: [docs/SPEC.md](SPEC.md) (draft 7, protocol v2)

Because v1 is not deployed, implementation proceeds directly to **protocol v2**
with no v1 backwards-compatibility layer. Every implementation milestone
(`M0`–`M8`) is paired with an explicit, blocking **test milestone (`T0`–`T8`)**,
followed by dedicated **security verification (`TS`)** and **release / load
readiness (`TR`)** milestones. No implementation milestone is considered complete
until its paired test milestone passes.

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
│   ├── illumos/             # Phase 3
│   └── test/                # POSIX sh collector harness + distro/adversarial fixtures
├── schemas/
│   ├── policy.schema.json   # JSON Schema 2020-12 for TOML policy validation
│   └── openapi.json         # OpenAPI 3.1 schema for Read API
├── test/
│   ├── security/            # cross-cutting adversarial & plane-isolation test suite (TS)
│   ├── e2e/                 # full-stack agent <-> server integration tests (T7/TR)
│   └── load/                # 1,000-subject contention & latency benchmark (TR)
└── docs/
    ├── SPEC.md
    └── IMPLEMENTATION_PLAN.md
```

### Dependency Guidelines
Keep dependencies minimal and standard-library-first:
- **TLS / Crypto:** Go stdlib only (`crypto/tls`, `crypto/x509`, `crypto/ed25519`, `crypto/sha256`, `crypto/hmac`).
- **Database:** `modernc.org/sqlite` (direct dependency after `go mod tidy`; keep SQL Postgres-portable).
- **Policy & Schemas:** mature TOML v1.0 parser (e.g., `github.com/BurntSushi/toml`) and JSON Schema 2020-12 validator.
- **Security Standards:** existing libraries for Package URL parsing, CVSS v3.1/v4.0 scoring (never hand-written), and distro version comparison (`dpkg`, `rpm`, `apk`, semver).

---

## 2. Collector Execution Privileges & Isolation Model

- **Agent user:** `secmon-agent` runs as a dedicated **unprivileged user**
  (e.g., `secmon:secmon`), never `root` ([SPEC.md §15](SPEC.md#15-security-considerations)).
- **Default collector privileges:** Collectors are spawned as unprivileged child
  processes (`LC_ALL=C`, stdin `/dev/null`, timeout 30 s).
- **Root-only inputs handled at install time:** `/sys/class/dmi/id/product_uuid`
  is `0400 root:root` on Linux. The installer (running as root) reads it once
  and writes `<subject-state-dir>/00-identity/identity.json` owned by `secmon`
  ([SPEC.md §4.2](SPEC.md#42-resolving-system-identity), [§4.5](SPEC.md#45-identity-pinning)).
- **Optional non-root group memberships:**
  - `systemd-journal` or `adm` if `40-logging` performs `log.canary.local`
    checks against local journal/syslog files.
  - `proc` (or the host's `hidepid` group) only on hosts mounting `/proc` with
    `hidepid=2` so `40-logging` and `10-boot` can inspect `/proc/[0-9]*/comm`
    and `/proc/1/stat`.
  - Service-specific read-only group or local API token (owned by `secmon`,
    `0600`) for `collectors/svc/*`.
- **Enforcing agent-vs-collector secret isolation (§5.1, §7.1):**
  Putting the agent's Ed25519 private key and `seq` outside `SECMON_STATE_DIR`
  in a `0700` directory owned by `secmon` only prevents *accidental* access if
  collectors run as the same UID. On Linux, the agent enforces a real boundary
  between collector child processes and the agent-private directory via one of:
  1. **Linux Landlock LSM (preferred, rootless, kernel ≥ 5.13):** restrict each
     collector child process so it cannot open/stat the agent-private directory
     and can only write inside its own `$SECMON_STATE_DIR/<collector>/` and
     `/tmp`.
  2. **Separate collector UID (fallback for older kernels / FreeBSD / illumos):**
     run `secmon-agent` under `secmon` and spawn collectors under an
     unprivileged `secmon-collector` UID (e.g., via privilege-separated helper)
     that has no permission on the agent-private directory.

---

## 3. Milestone & Testing Schedule Overview

| Impl | Scope | Test Milestone | Primary Test Targets | Blocking Exit Criteria |
|---|---|---|---|---|
| **M0** | Protocol, JCS, strict JSONL, registry, `emit` | **T0** | `internal/{clock,jcs,proto,registry}`, `cmd/secmon-agent` (`emit`) | RFC 8785 vectors pass; 30 s fuzzing zero crashes; ≥90% branch coverage on parser & validators |
| **M1** | Agent runner, isolation, Linux & svc collectors | **T1** | `cmd/secmon-agent`, `collectors/test/` | All distro/container/K8s fixtures pass; hostile-input injection fails closed; Landlock/isolation test blocks private-key read |
| **M2** | SQLite schema, TOML policy, mTLS auth, 3 planes | **T2** | `internal/{store,policy,auth,api}` | Policy JSON Schema & `SIGHUP` tests pass; enrol/rotate/re-enrol pass; reporter cert rejected on read/admin planes |
| **M3** | Ingest TX, state/rules, CloudEvents, sweeps | **T3** | `internal/{store,rules,api}` | Atomic rollback, `409` per-reporter dedup, `MAX(last_seq,seq)`, classification lock, liveness/TLS/sync sweeps pass |
| **M4** | Canary syslog (UDP/TCP/TLS) & query-out | **T4** | `internal/canary` | Ring buffer bounds proven under 100k flood (0 DB rows); RFC 6587/5425 framing; `canary_max_age` closes omission bypass |
| **M5** | Base OS support lifecycle (EOL) engine | **T5** | `internal/eol` | Standard vs. ESM/LTS/EUS fixtures, FreeBSD normalization, `SUPPORT_END` fallback, `eol_soon`/`eol`/`supported` sweeps pass |
| **M6** | Async OSV/KEV/NVD vuln & CVE matcher | **T6** | `internal/vuln` | Golden CVE set tests pass; KEV escalation (`vuln_exploited`); missing inventory preserves findings; 25k-purl timeout test passes |
| **M7** | Read API, OpenAPI, SBOM, CSV, HTML, MCP, push | **T7** | `internal/{api,mcp,output}`, `test/e2e` | All responses validate against `openapi.json`; CycloneDX/SPDX schema pass; group-scope & nonce-redaction pass; E2E green |
| **M8** | List ring GC, 400d retention, FreeBSD/illumos | **T8** | `internal/store`, `collectors/{freebsd,illumos}` | GC deletes unreferenced lists & expired pins without losing active state; FreeBSD & SmartOS fixtures pass |
| — | Cross-cutting adversarial & security suite | **TS** | `test/security/...` | 100% pass on all §3 & §15 security invariants (injection, evasion, cross-subject oracle, plane isolation, prompt injection) |
| — | Full-stack E2E & 1,000-subject load benchmark | **TR** | `test/e2e/...`, `test/load/...` | P99 ingest < 200 ms under fleet OSV refresh; 0 `SQLITE_BUSY` errors; `go test -race` & `go vet` clean |

---

## 4. Detailed Implementation & Test Milestones

### Milestone 0 — Core Protocol, Strict Parsing & Key Registry
**Spec coverage:** §4.1, §5, §6.3, §8

#### Implementation (`M0`)
1. Run `go mod tidy` (promote `modernc.org/sqlite` to direct dependency).
2. `internal/clock`: injectable `Clock` interface (`Real`, `Fake`).
3. `internal/jcs`: RFC 8785 canonical JSON serializer for string arrays (no `<`/`>`/`&` HTML escaping) and `SHA256(list)`.
4. `internal/proto`:
   - Strict I-JSON (RFC 7493) decoder rejecting duplicate member names, invalid UTF-8, NUL bytes, trailing tokens, and excessive nesting depth.
   - Strict JSONL collector output parser enforcing exact `{k, v}` or `{k, list}` objects, compact single-line records, mandatory trailing LF, no blank lines/comments, no duplicate keys per collector, and all §5.2 size/count caps (key ≤200 B, scalar ≤4 KiB, list ≤25,000 items / ≤4 MiB, ≤500 keys/collector, ≤16 MiB output).
   - `asset.id` ABNF validator (§4.1, ≤256 B).
5. `internal/registry`: v2 key definitions (§8.1, §8.3), type validators (`int`, `time` with `max_clock_skew` default 5 min, `date` `YYYY-MM-DD`, `enum`, `hash`, `purl` ≤512 B), required keys per profile, and volatile key list.
6. Agent helpers: `secmon-agent emit kv <k> <v>`, `secmon-agent emit list <k>` (LF-split stdin; exits non-zero on invalid UTF-8/NUL/bad key), and `secmon-agent run-collector <path> --pretty`.

#### Test Milestone `T0` (Blocking Gate for M0)
- **Test files:** `internal/jcs/jcs_test.go`, `internal/proto/proto_test.go`, `internal/proto/fuzz_test.go`, `internal/registry/registry_test.go`, `cmd/secmon-agent/emit_test.go`.
- **Required test cases:**
  - `jcs`: official RFC 8785 test vectors; strings containing `<`, `>`, `&`, U+2028, U+2029, quotes, backslashes, non-ASCII UTF-8; verify exact SHA-256 against an independent Python `json.dumps(..., ensure_ascii=False, separators=(',',':'))` vector.
  - `proto`: valid `kv` & `list`; reject duplicate keys in same JSON object (`{"k":"a","k":"b","v":"1"}`), duplicate keys across lines, missing final LF, CRLF/blank/comment lines, extra members, both `v` and `list`, neither `v` nor `list`, invalid UTF-8 bytes, embedded NUL, key >200 B, scalar >4 KiB, list >25,000 items, list >4 MiB, >500 keys, >32 collectors, >2,000 total keys, nesting depth >16.
  - `registry`: `asset.id` valid/invalid ABNF (whitespace, `%`, `?`, `#`, control chars, >256 B); `time` rejected at `now + 5m01s`, accepted at `now + 4m59s`; `date` rejects `2026-02-29` and `2026-13-01`; `purl` >512 B or malformed rejected.
  - `emit`: round-trip `emit kv` and `emit list` through strict `proto` parser; verify non-zero exit on NUL/invalid UTF-8/bad key name.
- **Commands & pass criteria:**
  ```sh
  go test -race -cover ./internal/clock ./internal/jcs ./internal/proto ./internal/registry
  go test -fuzz=FuzzParseCollectorJSONL -fuzztime=30s ./internal/proto
  go test -fuzz=FuzzDecodeSnapshotIJSON -fuzztime=30s ./internal/proto
  ```
  Pass criteria: 0 failures, 0 data races, 0 fuzz crashes, ≥90% coverage in `internal/proto`, `internal/jcs`, and `internal/registry`.

---

### Milestone 1 — Agent Runtime, Isolation & Linux Collectors (Phase 1)
**Spec coverage:** §4.2–§4.6, §5.1–§5.6, §6.2, §6.4, §8.1–§8.4

#### Implementation (`M1`)
1. **Agent runner (`cmd/secmon-agent`):**
   - Multi-subject TOML config (`[subjects.self]`, `[subjects."svc:..."]`), server URL, server CA/SPKI pin, interval, timeouts.
   - Separate agent-private directory (`0700`: Ed25519 key, cert, per-subject `seq`, acknowledged list hashes) and per-collector state dirs (`<state-root>/<subject-hash>/<collector>/`).
   - Landlock (Linux ≥ 5.13) / separate-UID collector sandboxing blocking access to the agent-private directory.
   - Lexical collector execution, `LC_ALL=C`, stdin `/dev/null`, 30 s timeout, `SECMON_EMIT`, `SECMON_SUBJECT`, `SECMON_ASSET_ID` (preserved for `00-identity`, overwritten with resolved ID thereafter).
   - Fail-closed output handling (discard entire stdout on non-zero exit, timeout, or parse error; emit capped ≤512 B `error`), intra-agent first-owner-wins (`agent.warnings`), `-dry-run` (zero state/seq mutation), mTLS client with `409 missing_lists` resend, exponential backoff without stale snapshot queuing, and immediate deletion of single-use enrolment tokens.
2. **Linux collectors (`collectors/linux/`):**
   - `00-identity`: DMI-first precedence, placeholder DMI filtering (`id.dmi_uuid_invalid`), `identity.json` pinning (`asset.previous_id`), container hints (`id.host_dmi_uuid`, `id.image_machine_id`), `host.name`, normalized `host.arch`, `asset.profile=system`.
   - `10-boot`: `boot.id`, `boot.time`, `proc1.started`.
   - `20-os`: `os.type=linux`, `os.id`, `os.name`, `os.version`, `os.description`, optional `os.support_end` (`SUPPORT_END`), `kernel.{name,release,version,machine}`.
   - `30-packages`: sorted purl lists for `dpkg` (`upstream` qualifier), `rpm` (`epoch`, `version-release`, `arch`, `distro`), `apk`; `pkg.reboot_required`.
   - `40-logging`: single-process `/proc` scan, `log.{syslog,auditd,forwarder}`, validated 32-hex nonce, RFC 5424 `logger` emission, previous-nonce local check (`log.canary.local`).
3. **Service collectors (`collectors/svc/`):**
   - Generic `svc-records` passthrough (local status file or localhost HTTP with strict timeout, body cap, redirects disabled) and lockfile-to-purl parser (`go.sum`, `package-lock.json`, `composer.lock`).

#### Test Milestone `T1` (Blocking Gate for M1)
- **Test files:** `cmd/secmon-agent/runner_test.go`, `cmd/secmon-agent/isolation_linux_test.go`, `collectors/test/run_linux_tests.sh`, `collectors/svc/svc_test.go`.
- **Required test cases:**
  - **Runner:** partial output from a collector exiting 1 or timing out is 100% discarded; second collector re-emitting an earlier key is ignored and recorded in `agent.warnings`; `-dry-run` does not create or increment `seq`; `409 missing_lists` triggers exactly one resend containing only the requested hashes; single-use enrolment token file is removed after `204`/`200` enrol.
  - **Collector isolation (Linux):** spawn a test collector attempting `cat $AGENT_PRIVATE_DIR/key.pem` and `cat $AGENT_PRIVATE_DIR/seq` → verify `EACCES` under Landlock / separate UID.
  - **Linux collector fixtures (`collectors/test/`):**
    - `00-identity`: root-readable valid DMI vs. placeholder DMI (`00000000-...`, `ffffffff-...`, `03000200-0400-0500-0006-000700080009`) vs. unreadable DMI with pre-pinned `identity.json` vs. cloned VM where readable DMI differs from pinned hint (`asset.previous_id`); Docker/Podman/K8s container fixtures verifying host DMI → `id.host_dmi_uuid` and image machine-id → `id.image_machine_id`.
    - `20-os`: Ubuntu 24.04 (with `SUPPORT_END`), Debian 12, Alpine 3.20, RHEL 9, and hostile `/etc/os-release` containing embedded quotes, tabs, and injection strings.
    - `30-packages`: `dpkg` (binary != source package), `rpm` (multi-version `kernel` packages + epochs + `gpg-pubkey`), `apk` (hyphenated versions), and `pkg.manager=none`; verify output is byte-wise sorted valid purls accepted by `internal/registry`.
    - `40-logging`: mocked `/proc` + fake `logger` verifying 32-hex nonce, `log.canary.submitted=yes/no`, and `log.canary.local=found/absent` across two consecutive runs.
  - **Service collectors:** mock localhost HTTP server attempting 302 redirect (must fail), slow hang past timeout (must fail), and >16 MiB body (must fail); valid JSONL status file passes through unchanged.
- **Commands & pass criteria:**
  ```sh
  go test -race -v ./cmd/secmon-agent/... ./collectors/svc/...
  ./collectors/test/run_linux_tests.sh
  ```
  Pass criteria: every collector fixture output parses cleanly through `secmon-agent run-collector` with 0 schema/type violations; isolation test proves collector cannot read agent private key.

---

### Milestone 2 — Server Storage, Policy, Auth & Plane Separation
**Spec coverage:** §6.1–§6.2, §7, §12.3, §13

#### Implementation (`M2`)
1. `internal/store`: SQLite WAL schema (`subjects`, `reporter_seq`, `reporter_pins`, `enrol_tokens`, `state`, `volatile`, `lists`, `reporter_lists`, `subject_list_ring`, `events`, `conditions`, `canaries`, `findings`, `vuln_aliases`, `vuln_triage`, `os_lifecycle`, `output_cursors`, `read_tokens`).
2. `internal/policy`: TOML parser, `schemas/policy.schema.json` validator, `SIGHUP` hot-reload, selector matcher (first-match `[[severity]]`, first-match-per-field `[[thresholds]]`/`[[quotas]]`, `[[grants]]`).
3. `internal/auth`: direct mTLS listener (TLS 1.3 or TLS 1.2 AEAD-only), Mode 1 SPKI pin extraction, `POST /v2/enrol` (hashed tokens, scope, `max_active_subjects`, per-IP/per-token rate limit, `re-enrol` gate, classification lock), `POST /v2/rotate` (single pending pin, 24 h TTL, auto-promote on first connection), Mode 2 external CA URI SAN (`tag:uraeus.com,2026:secmon/asset/...`) / SPIFFE mapping.
4. Plane separation (`internal/api`, `cmd/secmon-server`):
   - **Reporter ingress** (`-ingress-listen :8443`, direct mTLS, write-only): `POST /v2/snapshot`, `POST /v2/enrol`, `POST /v2/rotate`.
   - **Read & LLM plane** (`-read-listen 127.0.0.1:8080`, read-only scoped tokens): `GET /v2/*`, HTML UI, `POST /v2/mcp`.
   - **Admin plane** (`secmon-server admin …` CLI over a local `0600` Unix domain socket, no network port): token minting, pin revocation, reclassification (`group`, `support_tier`), VEX triage, policy reload.
   - Configure explicit `http.Server` timeouts (`ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`) and 16 MiB `MaxBytesReader` (`413`).

#### Test Milestone `T2` (Blocking Gate for M2)
- **Test files:** `internal/policy/policy_test.go`, `internal/auth/auth_test.go`, `internal/auth/mtls_test.go`, `internal/api/planes_test.go`.
- **Required test cases:**
  - **Policy:** valid/invalid TOML rejected by JSON Schema; `SIGHUP` reload with broken TOML keeps previous policy active and logs error; verify `[[thresholds]]` merges per field across matching selectors while `[[severity]]` stops at first match.
  - **mTLS & Enrolment:** reject TLS <1.2 and non-AEAD ciphers; Mode 1 self-signed Ed25519 enrol succeeds and locks classification; second enrol for same ID with normal token fails (`403`), succeeds only with `re-enrol` token and raises `reporter_reenrolled`; reusable group token stops accepting new subjects once `max_active_subjects` is reached; expired/revoked token rejected (`401`).
  - **Key rotation:** `POST /v2/rotate` creates pending pin and emits `reporter_key_rotated` (`pending:<spki>`); second concurrent rotate rejected (`409`); both old and new cert authenticate during 24 h window; first request with new cert promotes pin, invalidates old cert, and emits `reporter_key_rotated` (`active:<spki>`); advancing `clock.Fake` past 24 h expires unused pending pin.
  - **Mode 2 CA:** valid client cert with `tag:uraeus.com,2026:secmon/asset/linux:dmi:abc` accepted; untrusted CA or missing/wrong URI SAN rejected.
  - **Plane separation:** reporter mTLS cert receives `401`/`403` (or 404 on ingress listener) for every Read/MCP/Admin route; read-only token rejected on `/v2/snapshot`, `/v2/enrol`, `/v2/rotate`, and Admin routes; >16 MiB request returns `413`.
- **Commands & pass criteria:**
  ```sh
  go test -race -v ./internal/policy ./internal/auth ./internal/api -run 'Test(Policy|Auth|MTLS|Enrol|Rotate|Planes)'
  ```
  Pass criteria: 100% pass across Mode 1, Mode 2, rotation TTL, policy reload, and plane-isolation tests.

---

### Milestone 3 — Snapshot Ingest, State Engine, Rules & Sweeps
**Spec coverage:** §4.6–§4.7, §5.5–§5.7, §6.3–§6.5, §9.1, §9.3–§9.4, §12.1–§12.4

#### Implementation (`M3`)
1. Per-reporter ingress rate limit (1/30 s, burst 3) and max-1 in-flight concurrency gate (`429`) before full body decode or DB lock.
2. Atomic ingest TX: I-JSON & `max_clock_skew` (5 min) check, grant & observer `ext.<alias>.` prefixing, server-side JCS SHA-256 verification + per-reporter `409 missing_lists`, `MAX(last_seq, seq)`, server-authoritative classification enforcement (`classification_drift`), `agent.interval` clamping, key ownership (`key_conflict`), type checks (`value_invalid`), failed-collector carry-forward, `collector_removed`, `required_key_missing`.
3. Rule engine (`internal/rules`): prefix stripping for observers, full CloudEvents 1.0 catalogue (§12.2), firing/resolved `conditions`, policy severity/suppression, 1 KiB `detail` cap, per-subject hourly event dampening (`subject_throttled`).
4. Sweep loop: liveness (`srv.liveness` & `srv.ext.<alias>.liveness`), TLS expiry (`srv.tls.expiry`), sync freshness (`srv.sync.<source>.freshness`).

#### Test Milestone `T3` (Blocking Gate for M3)
- **Test files:** `internal/store/ingest_test.go`, `internal/store/sweep_test.go`, `internal/rules/rules_test.go`, `internal/api/ratelimit_test.go`.
- **Required test cases:**
  - **Dedup & integrity:** Reporter A uploads list `H` → `204`; Reporter B references `H` without body → `409 {"missing_lists":[H]}`; forged body with mismatched hash → `400`; unreferenced list in `lists` → `400`.
  - **Anti-evasion:** reporter attempts to change locked `asset.lifecycle`, `asset.group`, `asset.support_tier`, or push `agent.interval` > `max_interval` → locked value preserved, `classification_drift` raised; replaying `seq=1,2,3` after `seq=50` fires `seq_regressed` on all three; `collected_at` at `now ± 6m` returns `400`; future `boot.time` or `sync.nvd.last_success` rejected with `value_invalid` keeping old value; `srv.*`, `ext.*`, and disallowed `x.*` rejected with `400`.
  - **Collector lifecycle:** `status: error` preserves old keys & emits `collector_failed`; subsequent `status: ok` emits `collector_recovered`; omitting collector closes its keys & emits `collector_removed`; omitting required profile key emits `required_key_missing`.
  - **Observer & grants:** observer snapshot stored under `ext.<alias>.*` triggers `tls_cert_expiring` via prefix-stripped rule matching and records observer as `reporter` in CloudEvent data; ungranted subject returns `403`.
  - **Sweeps (fake clock):** `long` asset → `asset_silent` (`warn`, firing `liveness`) after `3 × interval`, `ephemeral` → `asset_gone` (`info`), return → `asset_returned` (resolved `liveness`); `tls.cert.not_after` transitions `ok` → `soon` → `expired` → `ok`; `sync.<source>` transitions `ok` → `stale` → `ok` (including missing policy-expected source).
  - **Dampening & rate limits:** 51st event in 1 hour from one subject emits a single `subject_throttled` and suppresses further events until next hour; concurrent 2nd snapshot from same reporter gets `429` while another reporter succeeds.
- **Commands & pass criteria:**
  ```sh
  go test -race -v ./internal/store ./internal/rules ./internal/api
  ```
  Pass criteria: 0 failures, 0 races, all CloudEvents validated against CloudEvents 1.0 JSON schema.

---

### Milestone 4 — Logging Canary Delivery & Verification
**Spec coverage:** §9.2, §10

#### Implementation (`M4`)
1. `internal/canary`: hardened syslog listener supporting UDP (RFC 5426), TCP octet-counting (RFC 6587), and TLS (RFC 5425) with packet/line caps, per-IP rate limits, connection caps, read timeouts, and fixed-size 5-minute TTL in-memory ring buffer for early arrivals (never writes unknown nonces to SQLite).
2. Query-out `StoreAdapter` interface with static timestamp-only query templates; Axiom APL adapter as first implementation.
3. Authenticated `POST /v2/canary` endpoint.
4. Sweep logic for `srv.canary` enforcing `canary_max_age` on all alive `profile=system` subjects regardless of whether `log.canary.*` was emitted, annotating `canary_missing` with `log.canary.local` (`local` vs. `none`).

#### Test Milestone `T4` (Blocking Gate for M4)
- **Test files:** `internal/canary/syslog_test.go`, `internal/canary/query_test.go`, `internal/canary/eval_test.go`.
- **Required test cases:**
  - **Framing & delivery:** valid RFC 5424 UDP, RFC 6587 TCP octet-counted, and RFC 5425 TLS messages mark pending canary received; malformed framing or oversized lines dropped safely without panic/leak.
  - **Early arrival & ring buffer:** canary arriving via syslog 10 s *before* snapshot is held in ring buffer and reconciled upon snapshot ingest; canary arriving 6 min early is evicted by TTL.
  - **Syslog DoS resilience:** send 100,000 random valid-format nonces via UDP/TCP → assert SQLite `canaries` table has **0 rows inserted** and ring buffer memory stays capped.
  - **Query-out safety:** mock Axiom HTTP server verifies request body contains only static APL template + timestamps (never `asset.id` or `host.name`), extracts `nonce=[0-9a-f]{32}` server-side.
  - **Anti-evasion sweep:** subject stops running `40-logging` after one successful canary → advance `clock.Fake` past `canary_max_age` → assert `srv.canary` flips `ok` → `missing` and fires `canary_missing` with diagnostic `local`/`none`.
- **Commands & pass criteria:**
  ```sh
  go test -race -v ./internal/canary/...
  go test -fuzz=FuzzParseSyslogFrame -fuzztime=30s ./internal/canary
  ```
  Pass criteria: 0 failures, 0 fuzz crashes, 0 DB rows written for unknown nonces.

---

### Milestone 5 — Base OS Support Lifecycle (EOL) Engine
**Spec coverage:** §4.6, §8.1, §9.6, §12.2

#### Implementation (`M5`)
1. `internal/eol`: `sync.endoflife.*` worker syncing `endoflife.date` JSON feeds + optional local TOML overrides into `os_lifecycle`, reporting its own sync status under the server subject.
2. Resolver mapping `(os.id, os.version, asset.support_tier)` (including FreeBSD patch-level stripping `14.3-RELEASE-p2` → `14.3`, Ubuntu/Debian/RHEL standard vs. LTS/ESM/ELTS/EUS, rolling distros → `unknown`, `/etc/os-release` `os.support_end` fallback hint).
3. Derived `srv.os.eol_date` and `srv.os.support_status` (`supported`, `eol_soon`, `eol`, `unknown`), evaluated on ingest and sweep against policy `os_eol_warn_days` (default 90 days), firing `os_eol_soon`, `os_eol`, and `os_supported`.

#### Test Milestone `T5` (Blocking Gate for M5)
- **Test files:** `internal/eol/sync_test.go`, `internal/eol/resolver_test.go`, `internal/eol/testdata/*.json`.
- **Required test cases:**
  - **Golden distro matrix:** frozen `endoflife.date` fixtures for Ubuntu (`22.04`, `24.04` under `standard` vs. `esm`), Debian (`11`, `12` under `standard` vs. `lts` vs. `elts`), RHEL (`8`, `9` under `standard` vs. `eus`), Alpine (`3.19`, `3.20`), FreeBSD (`14.3-RELEASE-p2`), Arch/Debian sid/SmartOS (`unknown`).
  - **Fallback & precedence:** feed date overrides `os.support_end` hint; when feed lacks release, `os.support_end` is used as fallback; reporter attempting to claim `asset.support_tier=esm` is blocked by server-authoritative classification.
  - **Time-driven condition transitions (`clock.Fake`):**
    - `eol_date - 91d` → `supported` (no event)
    - `eol_date - 90d` → `eol_soon` (`os_eol_soon`, `warn`, ▲ `os_eol`)
    - `eol_date + 1d` → `eol` (`os_eol`, `crit`, ▲ `os_eol`)
    - OS upgrade snapshot to supported version → `supported` (`os_supported`, `info`, ▼ `os_eol`)
  - **Feed staleness:** stopped `sync.endoflife` triggers `sync_stale` on server subject.
- **Commands & pass criteria:**
  ```sh
  go test -race -v ./internal/eol/...
  ```
  Pass criteria: 100% pass on all distro/tier/clock transition fixtures.

---

### Milestone 6 — Vulnerability & CVE Matching Engine
**Spec coverage:** §11, §12.2, §13

#### Implementation (`M6`)
1. `internal/vuln`: sync workers for **initial priority ecosystems** (D33)—OSV bundles (`Debian`, `npm`, `Go`), FreeBSD `VuXML`, SmartOS `pkg-vulnerabilities`, CISA KEV (`sync.cisa-kev.*`), and NVD CVSS fallback (each tracked via server `sync.<source>.*`); `rpm`/`apk`/other ecosystems follow behind the same matcher interface.
2. Bounded async worker pool outside ingest TX with per-subject timeout and purl deduplication; version comparators for `dpkg`, `pkg` (FreeBSD), `pkgsrc` (SmartOS), `npm`, and `golang` (plus `rpm`/`apk` hooks); CVSS v4.0/v3.1 library scoring; KEV-first severity prioritization (`crit` / `warn` / `info`).
3. Normalized `findings` + `vuln_aliases` persistence, deduplicated CVE projection (`srv.vuln.cve_count`, `srv.vuln.count.<severity>`, `srv.vuln.findings`), OpenVEX-aligned triage (`vuln_triage`), `vuln_new` / `vuln_fixed` / `vuln_exploited` / `vuln_mismatch` events, and preservation of open findings when `pkg.inventory` disappears.

#### Test Milestone `T6` (Blocking Gate for M6)
- **Test files:** `internal/vuln/version_test.go`, `internal/vuln/matcher_test.go`, `internal/vuln/kev_test.go`, `internal/vuln/triage_test.go`, `internal/vuln/testdata/*`.
- **Required test cases:**
  - **Version edge cases:** dpkg epochs (`1:2.3-1`), tilde pre-releases (`1.0~rc1 < 1.0`), Debian security suffixes (`+deb12u3`); FreeBSD `pkg` versions (`1.2.3_1,1`); SmartOS `pkgsrc` (`nb1`, `rc1`); `npm` & Go semver (`v1.2.3`, pseudo-versions).
  - **Golden CVE set matching:** frozen Debian (binary != `upstream` source package), Node (`package-lock.json`), Go (`go.sum`), FreeBSD (`pkg query`), and SmartOS (`pkg_info`) snapshots against frozen OSV + VuXML + `pkg-vulnerabilities` + KEV + NVD fixtures → verify exact deduplicated `CVE-*` set across `id` + `aliases`, `srv.vuln.cve_count`, and per-severity counts.
  - **Prioritization & KEV escalation:** CVE with CVSS 5.3 in KEV → `crit`; CVE with CVSS 7.0 not in KEV → `warn`; CVSS 6.9 or no score → `info`; adding an existing open CVE to KEV feed fires `vuln_exploited` (`crit`) with no package change on the asset.
  - **Lifecycle & anti-evasion:** patching package fires `vuln_fixed` (`cause=package_change`); advisory withdrawal fires `vuln_fixed` (`cause=advisory_update`); omitting `30-packages` or flipping `pkg.manager=none` **does not** emit `vuln_fixed` and keeps all findings open; `pkg.audit` disagreement fires `vuln_mismatch`.
  - **Triage (OpenVEX):** marking a finding `not_affected` with 30-day expiry excludes it from active counts while keeping it queryable via `triage=all`; advancing `clock.Fake` past expiry or adding the CVE to KEV re-opens it automatically.
  - **Async isolation:** synthetic 25,000-purl inventory with tight worker timeout times out cleanly without blocking snapshot ingestion for other subjects.
- **Commands & pass criteria:**
  ```sh
  go test -race -v ./internal/vuln/...
  ```
  Pass criteria: 100% golden CVE match accuracy, zero false `vuln_fixed` on missing inventory, worker timeout test passes cleanly.

---

### Milestone 7 — Read API, Exports, HTML UI, Outputs & MCP
**Spec coverage:** §12.4–§12.5, §14, §15

#### Implementation (`M7`)
1. `internal/api`: OpenAPI 3.1 schema (`schemas/openapi.json`, `GET /v2/openapi.json`), Read API (`GET /v2/summary`, `/v2/conditions`, `/v2/assets`, `/v2/assets/{id}`, `/v2/events`, `/v2/vulns?group_by=asset|cve`, `/v2/diff`, `/v2/lists/{sha256}`), group-scoped read-token enforcement, `log.canary.nonce` redaction.
2. Exports & HTML UI: `GET /v2/assets/{id}/sbom?format=cyclonedx|spdx`, CSV exports with formula-injection prefixing, hardened HTML UI (strict CSP, `nosniff`, separate `current` vs. `history` SQL queries, OS EOL & CVE views).
3. `internal/mcp`: read-only MCP server (stdio + `POST /v2/mcp`) exposing the 7 §14.3 tools with bounded pagination and structured untrusted-field isolation (§14.4).
4. `internal/output`: HTTP NDJSON push worker with persistent DB cursor (`output_cursors`), at-least-once retry, Standard Webhooks HMAC-SHA256 signing, and optional extra timestamp field (Axiom-compatible).

#### Test Milestone `T7` (Blocking Gate for M7)
- **Test files:** `internal/api/read_test.go`, `internal/api/export_test.go`, `internal/api/ui_test.go`, `internal/mcp/mcp_test.go`, `internal/output/webhook_test.go`.
- **Required test cases:**
  - **OpenAPI contract:** validate responses from every `GET /v2/*` endpoint against `schemas/openapi.json`.
  - **CVE & OS EOL reporting:** verify `GET /v2/vulns?asset=<id>&group_by=asset` returns exact deduplicated CVE set; `GET /v2/vulns?cve=CVE-...&group_by=cve` returns all affected assets; `GET /v2/assets?os_support_status=eol_soon` and `GET /v2/summary` report accurate EOL counts and dates.
  - **Scope & confidentiality:** group-scoped token (`web/*`) cannot read `db/*` via `/v2/assets`, `/v2/vulns`, `/v2/events`, `/v2/lists/{sha}`, `/v2/diff`, or MCP; verify `log.canary.nonce` never appears in any endpoint, export, HTML page, or MCP tool output.
  - **Exports & UI:** CycloneDX and SPDX outputs validate against official JSON schemas; CSV prefixes cells starting with `=`, `+`, `-`, `@`, `\t`, `\r` with `'`; HTML responses include strict `Content-Security-Policy` and `X-Content-Type-Options: nosniff`; asset with 3,000 history rows still displays all unchanged current keys on `/asset`.
  - **MCP:** stdio and HTTP transports pass MCP protocol conformance; responses truncate cleanly with pagination cursors; no write/admin tool exists; untrusted values remain strictly inside typed JSON string fields with control chars stripped.
  - **Push outputs:** mock receiver returns `503` twice then `200` → verify at-least-once delivery, cursor advancement across simulated server restart, and valid Standard Webhooks signature verification.
- **Commands & pass criteria:**
  ```sh
  go test -race -v ./internal/api ./internal/mcp ./internal/output
  ```
  Pass criteria: 100% OpenAPI/SBOM/MCP/webhook/escaping assertions pass.

---

### Milestone 8 — Retention, Garbage Collection & Additional Platforms
**Spec coverage:** §1.2, §4.2, §8.4, §13

#### Implementation (`M8`)
1. Storage GC: per-subject historical list ring (last 10 unique lists / 32 MiB) & unreferenced `lists` GC; 400-day state/event archival; `gone` subject pin cleanup; expired `canaries` cleanup.
2. Phase 2 container deployment docs & group-token examples; Phase 3 FreeBSD (`freebsd-version -ku`, `pkg query`, `pkg audit -F`, `jls`, VuXML) and illumos/SmartOS (`sysinfo`, `zonename`, `kstat`, `pkg_info`, `pkg_admin audit`, `vmadm`/`zoneadm`, pkgsrc) collectors.

#### Test Milestone `T8` (Blocking Gate for M8)
- **Test files:** `internal/store/gc_test.go`, `collectors/test/run_freebsd_tests.sh`, `collectors/test/run_illumos_tests.sh`.
- **Required test cases:**
  - **GC:** subject uploads 15 distinct package lists → ring retains current + last 10 (within 32 MiB), older unreferenced list bodies deleted while historical `packages_changed` events remain intact; shared list body still referenced by Subject B is *not* deleted when evicted from Subject A; advancing `clock.Fake` >400 days archives `gone` subjects and deletes their SPKI pins.
  - **FreeBSD & illumos fixtures:** identity precedence (`smbios.system.uuid` > `kern.hostuuid`, SmartOS `zonename` / `sysinfo` UUID), derived `boot.id`, `pkg`/`pkg_info` purl generation, VuXML and `pkg-vulnerabilities` matching.
- **Commands & pass criteria:**
  ```sh
  go test -race -v ./internal/store -run TestGC
  ./collectors/test/run_freebsd_tests.sh
  ./collectors/test/run_illumos_tests.sh
  ```

---

### Security Verification Milestone (`TS`) — Cross-Cutting Adversarial Suite
**Spec coverage:** §3 (design rule 4), §14.4, §15  
**Test package:** `test/security/...`

Runs as an independent CI gate verifying every security invariant end-to-end:
1. **Collector injection:** newlines, `__SECMON_EOF__`, NUL, invalid UTF-8, duplicate JSON keys, and oversized lines inside mocked `/etc/os-release` and package fields → escaped or failed closed with zero partial state.
2. **Compromised-reporter anti-evasion:** locked classification/support_tier tampering, `agent.interval` inflation, `40-logging` omission, `30-packages` omission (CVEs preserved), repeated `seq` replay, clock-skewed/future timestamps, reserved `srv.*`/`ext.*`/`x.*` injection.
3. **Cross-subject isolation:** `409` list existence-oracle test, blob hash forgery rejection, unauthorized subject grant (`403`), group-scoped token boundary tests across all Read/Export/MCP routes.
4. **Plane isolation:** reporter mTLS cert rejected on Read/MCP/Admin; read-only token rejected on Ingress/Admin.
5. **Blast-radius & DoS containment:** per-reporter `429` rate/concurrency caps, `subject_throttled` dampening without stalling healthy subjects' webhook cursors, 100k-message syslog flood (0 SQLite growth), reusable group token `max_active_subjects` exhaustion.
6. **Output & LLM hygiene:** HTML XSS + CSP, CSV formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`), server log control-char escaping, MCP structured prompt-injection isolation.

```sh
go test -race -v ./test/security/...
```

---

### Release Readiness & Load Milestone (`TR`)
**Test packages:** `test/e2e/...`, `test/load/...`

1. **Full-stack E2E (`test/e2e`):** spins up real `secmon-server` (mTLS ingress + read API + syslog + mock Axiom + mock webhook receiver) and `secmon-agent`:
   - Enrol with one-time token (verify token deleted) → push snapshot (`409` → resend → `204`).
   - Rotate key (`POST /v2/rotate` → reconnect with new key → old key rejected).
   - Deliver canary via syslog & mock Axiom → verify `srv.canary=ok`, then halt canary and advance clock → `canary_missing`.
   - Query `GET /v2/vulns?asset=<id>` for exact CVE set; update mock KEV feed → verify `vuln_exploited` (`crit`) delivered over signed HTTP NDJSON webhook.
   - Advance clock into `os_eol_warn_days` and past `srv.os.eol_date` → verify `os_eol_soon` / `os_eol` in `GET /v2/conditions` and MCP `list_os_eol`.
   - Export CycloneDX and SPDX SBOM via `GET /v2/assets/{id}/sbom`.
2. **Load & contention benchmark (`test/load`):**
   - 1,000 simulated subjects with 1,500-package inventories pushing staggered snapshots while an OSV/KEV feed refresh triggers full fleet async re-matching.
   - **Pass criteria:** P99 snapshot ingest < 200 ms, 0 `SQLITE_BUSY` errors, bounded RSS, zero dropped events on HTTP NDJSON output cursor.

```sh
go vet ./...
go test -race -count=1 ./...
go test -v -tags=load ./test/load/...
```

---

## 5. Definition of Done (Every Milestone)
- All spec requirements for `M<n>` implemented with zero `TODO` security bypasses.
- Paired test milestone `T<n>` implemented and green under `go test -race -count=1`.
- Fuzz targets (where applicable) run ≥30 s with 0 crashes.
- `schemas/policy.schema.json`, `schemas/openapi.json`, and `SPEC.md §18 Implementation status` updated to match what is built.
