# secmon specification

Status: draft 7, 2026-12-27. Describes protocol version 2. The code in this
repository implements v1; [§18](#18-implementation-status) lists the
differences. Decisions taken so far are in [§17](#17-decision-log).

The keywords MUST, SHOULD and MAY are used as in RFC 2119.

**Design principle: prefer existing standards.** This spec uses an existing
format, schema or protocol wherever one fits:

| Concern | Standard | Section |
|---|---|---|
| Collector output | JSON Lines | §5 |
| Wire JSON | I-JSON (RFC 7493) | §6 |
| Canonical form for hashing | JCS (RFC 8785) | §6.3 |
| Key names | OpenTelemetry semantic conventions | §8 |
| Package identifiers | Package URL (purl) | §8.2 |
| Vulnerabilities | OSV | §11 |
| Event envelope | CloudEvents 1.0 | §12.1 |
| Webhook signing | Standard Webhooks | §12.4 |
| Syslog | RFC 5424 / 5425 | §10, §12.4 |
| Policy file | TOML | §12.3 |
| Read API schema | OpenAPI 3.1 | §14.1 |
| LLM tool interface | Model Context Protocol (MCP) | §14.3 |

New formats are defined only where nothing existing fits.

## 1. Purpose

secmon reports on the security-relevant **state** of systems and services.
Reporters push key-value snapshots to a central server. The server keeps
the history of every value and turns changes in state into events.

It must answer, for every subject and across the fleet:

| Question | Built on |
|---|---|
| Is logging working, end to end? | logging posture keys + log canary (§10) |
| When did it reboot, and how often? | `boot.id`, `boot.time` |
| Which OS, kernel, package, application and dependency versions does it run? | `os.*`, `kernel.*`, `pkg.inventory`, `service.*`, `app.deps` |
| When does its base OS reach end of support? | `os.*`, `asset.support_tier`, derived OS lifecycle (§9.6) |
| Which known vulnerabilities apply to it? | inventories matched against advisories (§11) |
| Is its TLS certificate valid and far from expiry? | `tls.*`, derived expiry (§9.3) |
| Are its upstream data sources syncing, and is its data fresh? | `sync.*`, derived freshness (§9.4) |
| Is it still reporting? | derived liveness (§9.1) |

### 1.1 Non-goals

- Collecting or shipping logs. secmon checks that logging *works*. It may
  turn a change in state into an event, but it is not a log pipeline.
- Metrics. Values are expected to change rarely; this is not a TSDB.
- Remediation or configuration management. secmon only observes.
- Depending on any one vendor. Interfaces are checked for compatibility
  with common products (§12.5), but none of those products is required.

### 1.2 Subjects and platforms

A subject belongs to one of two **profiles**. The profile decides which
keys are required (§8).

| Profile | Kinds | Examples |
|---|---|---|
| `system` | `host`, `vm`, `container`, `zone`, `jail` | a Linux VM, a Docker container, a SmartOS zone |
| `service` | `service` | `vulntools.net`, `vivantrural.com`, an internal API |

Roll-out order:

| Phase | Subjects | Model |
|---|---|---|
| 1 | Linux hosts and VMs; services running on them | an agent on the system; it reports on itself and, as primary, on the services it runs (§6.2) |
| 2 | Linux containers | an agent in each container (the VM model, §4.6) |
| 3 | FreeBSD hosts, VMs, jails; illumos/SmartOS global zones, zones, bhyve/KVM guests | an agent on the system |
| later | containers, zones and jails seen from their host | a host agent reporting on its guests |
| later | anything that can't run an agent | agentless collection over SSH |
| later | services seen from outside | external probes as observers (§6.2) |

Everything platform-specific lives in collectors (§5). The protocol, the
agent and the server are the same everywhere.

## 2. Terms

- **Subject**: what a snapshot describes, identified by `asset.id`. It may
  be a system or a service.
- **Reporter**: who sends a snapshot. It authenticates with its own key
  (§7), and is itself a subject with its own `asset.id`.
- **Collector**: an executable that emits records about one subject (§5).
- **Agent**: runs collectors and pushes snapshots. It is the usual
  reporter.
- **Snapshot**: the complete set of key-value pairs one reporter knows
  about one subject at one moment.
- **List**: a multi-valued value (an array of strings), stored by its
  hash.
- **State**: the history of every key for every subject, kept as change
  points.
- **Owner**: the (reporter, collector) pair that is allowed to set a key
  (§5.6).
- **Derived state**: state computed by the server, under `srv.*`.
- **Event**: the interpretation of a change in state, produced by a rule.
  A **condition** is an event pair that opens and closes, e.g.
  `canary_missing` → `canary_recovered` (§12.2).
- **Server**: the consumer. Receives snapshots, stores state, derives
  events, serves reports. It is the only component that talks to external
  systems (§12.4).

## 3. Architecture

```
  system (VM, container, …)                          secmon server
  ┌─────────────────────────────────┐              ┌────────────────────────────┐
  │ collectors ─▶ agent ────────────────snapshot──▶│ enrolment, key pins  (§7)  │
  │   self + services it runs       │   (mTLS)     │ state (change points)      │
  │   (status files, lockfiles)     │              │ derived state  srv.*       │
  │ logger ─▶ syslog ─▶ log store ──────canary────▶│ rules ─▶ events            │
  └─────────────────────────────────┘ (push/pull)  │   ─▶ pull API, HTTP NDJSON,│
  external probe (observer, later) ─────snapshot──▶│      syslog, OTLP   (§12)  │
                                                   └────────────────────────────┘
```

Four design rules follow from the goals:

1. **Full snapshots, not deltas.** Each push carries the subject's whole
   state, as known to that reporter, so a lost or repeated push does no
   harm. The server works out what changed.
2. **Silence is a signal.** A compromised system can lie, but it is harder
   for it to keep reporting on schedule, keep its canaries arriving, and
   keep its syncs fresh. A missing report or a stale timestamp is treated
   as an event.
3. **Every byte from a reporter is untrusted input.** Framing is strict
   (§5), and values are escaped wherever they are output (§15).
4. **Monitored devices MUST NOT be able to compromise the monitoring
   system.** A compromised machine holding valid reporter credentials MUST
   NOT be able to: execute code on or pivot into the server; read or alter
   other subjects' state; silence its own liveness, canary, or policy
   controls; or degrade availability or alerting for the rest of the fleet
   through resource, storage, or event exhaustion (§6.5, §7.5, §15).

## 4. Identity

### 4.1 Grammar

An `asset.id` MUST match:

```
asset-id = scheme ":" rest
scheme   = 1*( %x61-7A / DIGIT )                 ; lowercase letters, digits
rest     = 1*( ALPHA / DIGIT / "." / "_" / "-" / ":" / "/" / "@" / "+" )
```

It is at most 256 bytes. Whitespace, `%`, `?`, `#`, quotes, backslashes and
control characters are excluded, so an ID can be placed in a URL path, a log
line, a filename or a certificate without ambiguity. URLs still
percent-encode it.

An ID is **unique** across the fleet and **stable** for the life of the
subject:

| Kind | Stable across | Expected to change on |
|---|---|---|
| host, VM | reboots, OS upgrades, reinstalls when the DMI UUID is readable | replacement of the VM |
| long-lived container | restarts | re-creation, unless operator-set |
| ephemeral container | its own lifetime | every new instance |
| zone, jail | reboots of zone and host | re-creation |
| service | everything | renaming of the service |

A subject MUST NOT need to see its parent to have an identity.

### 4.2 Resolving system identity

The identity collector (`00-identity`) MUST emit `asset.id`, using the
first rule that applies:

| # | Situation | `asset.id` | `asset.id_source` |
|---|---|---|---|
| 1 | `$SECMON_ASSET_ID` set by the operator | used verbatim | `operator` |
| 2 | Container with a discoverable container ID | `container:<runtime>:<id>` | `container-id` |
| 3 | Kubernetes pod, no container ID | `k8s:<namespace>/<pod>` | `k8s-pod` |
| 4 | Container, nothing else | `container:<runtime>:uuid:<persisted>` | `persisted-uuid` |
| 5 | SmartOS non-global zone | `smartos:zone:<zonename>` (the VM UUID) | `zonename` |
| 6 | illumos/SmartOS global zone | `smartos:node:<sysinfo UUID>`, else `illumos:hostid:<hostid>` | `sysinfo-uuid` / `hostid` |
| 7 | FreeBSD with a readable SMBIOS UUID | `freebsd:dmi:<smbios.system.uuid>` | `dmi-uuid` |
| 8 | FreeBSD with its own `kern.hostuuid` | `freebsd:hostuuid:<uuid>` | `hostuuid` |
| 9 | Linux host or VM with a valid DMI UUID | `linux:dmi:<uuid>` | `dmi-uuid` |
| 10 | Linux host or VM with `/etc/machine-id` | `linux:machine-id:<id>` | `machine-id` |
| 11 | Anything else | `<os>:uuid:<persisted>` | `persisted-uuid` |

**The DMI UUID takes precedence over `machine-id`.** It is assigned by the
hypervisor or the firmware, so it survives reinstalls and differs between
clones, whereas `machine-id` is often copied along with a cloned image. Two
caveats apply:

- **Invalid values.** A DMI UUID is not valid if it is all zeros, all
  `f`, or a known placeholder such as
  `03000200-0400-0500-0006-000700080009`. The collector MUST skip invalid
  values and SHOULD report them as `id.dmi_uuid_invalid`.
- **Root required.** On Linux, `product_uuid` is readable only by root.
  An agent that runs unprivileged depends on identity pinning (§4.5): the
  installer, which runs as root, reads the UUID once and pins it.

**Containers MUST NOT use host-level identifiers** for their own ID:

- DMI data visible inside a container belongs to the host. It is reported
  as `id.host_dmi_uuid`, a hint that can link the container to its host.
- A `machine-id` inside a container usually comes from the image and is
  shared by every container made from it. It is reported as
  `id.image_machine_id`, for information only.

"Persisted" means a random UUID written once to
`$SECMON_STATE_DIR/asset-uuid` and reused after that. For containers this
is only stable when the state directory is on a volume; without one, rule
4 behaves as "ephemeral".

Recommendations for operators:

- **Long-lived containers** SHOULD set `SECMON_ASSET_ID`, e.g.
  `ctr:<workload>/<instance>`.
- **Ephemeral containers** SHOULD rely on rules 2–4 and set
  `SECMON_ASSET_GROUP`.
- **Generic illumos zones**, whose names are free text, SHOULD set
  `SECMON_ASSET_ID`.

### 4.3 Service identity

A service has no hardware or kernel to derive an ID from. Its ID is
assigned:

| Form | Use |
|---|---|
| `svc:<fqdn>` | a service known by a DNS name, running in one place, e.g. `svc:vulntools.net` |
| `svc:<fqdn>/<component>` | one part of it, e.g. `svc:vulntools.net/api` |
| `svc:<fqdn>@<system-id-suffix>` | one instance of a service that runs on several systems (§6.2) |
| `app:<name>` / `app:<name>/<component>` | an internal service with no DNS name |

FQDNs are lowercase, written in IDNA A-label form, with no trailing dot.
A service has `asset.kind=service` and `asset.lifecycle=long`. The systems
that run it are reported as the hint `id.runs_on`, but the service's
identity does not depend on them: a site can move between hosts and keep
its history.

### 4.4 Identity hints

Every identifier the identity collector finds MUST be emitted, whether or
not it was used for `asset.id`. Where OpenTelemetry defines an attribute
with the same meaning, its name is used (§8).

| Key | Source |
|---|---|
| `id.dmi_uuid` | Linux `/sys/class/dmi/id/product_uuid`, FreeBSD `smbios.system.uuid`. On SmartOS bhyve/KVM guests it equals the `vmadm` UUID. |
| `id.dmi_uuid_invalid` | a placeholder value that was found and skipped |
| `id.host_dmi_uuid` | DMI UUID as seen from inside a container |
| `id.machine_id` | Linux `/etc/machine-id` (systems only) |
| `id.image_machine_id` | `machine-id` found inside a container |
| `id.hostuuid` | FreeBSD `kern.hostuuid` |
| `id.hostid` | illumos `hostid` |
| `id.sysinfo_uuid` | SmartOS global-zone `sysinfo` UUID |
| `id.zonename` | illumos `zonename` |
| `container.id` | cgroup, mountinfo, `/run/.containerenv` (OTel) |
| `k8s.namespace.name`, `k8s.pod.name` | service-account namespace, `$POD_NAME` or hostname (OTel) |
| `id.runs_on` | services: list of the IDs of the systems that run it |

OTel's `host.id` is deliberately **not** used. OTel defines it as the
cloud instance ID or the machine ID, which conflicts with the precedence
rules in §4.2.

The server uses hints to:

- link a reinstalled VM to its previous self;
- spot collisions (§4.7);
- link guests and services to their hosts without either side having to
  see the other.

### 4.5 Identity pinning

Without pinning, identity could change just because of how the agent runs
(root or not, a hint that is sometimes unreadable). To prevent that, the
first resolution is pinned in `$SECMON_STATE_DIR/identity.json` (which
resolves to `<subject-state-dir>/00-identity/identity.json` when collectors
use per-collector state directories, §5.1; installers that pre-pin the DMI
UUID write to that exact path):

```json
{"asset.id":"linux:dmi:4c4c4544-0042-3510-8051-b4c04f4e3732","source":"dmi-uuid","hint":"4c4c4544-0042-3510-8051-b4c04f4e3732"}
```

On every later run, the identity collector compares the pinned hint with
what it can read now:

| Hint now | Action |
|---|---|
| same value | keep the pinned ID |
| unreadable (privilege, missing file) | keep the pinned ID |
| different value | the state directory was cloned or the system replaced: resolve again, write a new pin, report `asset.previous_id=<old>` |

An operator-set ID (`$SECMON_ASSET_ID`) always wins and is not pinned.

### 4.6 Kind, lifecycle, grouping, parent

| Key | Values | Default |
|---|---|---|
| `asset.kind` | `host vm container zone jail service` | detected; `service` is set by the reporter |
| `asset.profile` | `system service` | from kind |
| `asset.lifecycle` | `long ephemeral` | `ephemeral` for containers, `long` otherwise; `$SECMON_LIFECYCLE` overrides |
| `asset.group` | free text, e.g. `web/frontend`, or a service ID for service instances | `$SECMON_ASSET_GROUP` |
| `asset.parent` | parent's `asset.id` | `$SECMON_PARENT_ID`, or set by a parent agent that launches the guest's agent |
| `asset.support_tier` | `standard lts esm elts eus` | `standard` (server-side; determines OS EOL date, §9.6) |

**Classification is server-authoritative.** `asset.kind`, `asset.profile`,
`asset.lifecycle`, `asset.group` and `asset.support_tier` drive policy
selectors (§12.3), liveness transitions (§9.1) and OS lifecycle status
(§9.6). A compromised reporter MUST NOT be able to
downgrade its own alerting (e.g., switching `lifecycle` from `long` to
`ephemeral`, leaving a `db/*` group, or claiming extended OS support). The
server fixes these attributes from the enrolment token scope (§7.3), server
policy, or—where unset—locks them on first enrolment. Subsequent snapshots
that attempt to change a locked classification key MUST NOT alter the
server's policy or liveness evaluation and MUST raise `classification_drift`
(`warn`). Reclassification is an explicit operator action on the server.

**Containers (phase 2) follow the VM model.** Each container runs its own
agent in the same image, or as a second process in it, with
`-interval > 0` because containers have no cron. It reports its own state
as if it were a small VM. The differences from a VM are only in the
identity rules (§4.2) and the default lifecycle.

### 4.7 Collisions

Two subjects reporting the same `asset.id` MUST be detectable. The server
flags a collision when any of these happens:

- `seq` goes backwards (§6.4);
- `boot.time` goes backwards together with a change of `boot.id`;
- `id.*` hints flip back and forth between two values.

Each raises a `warn` event. The server MUST NOT try to split subjects
automatically.

With mTLS (§7), two machines can't report as the same reporter unless the
private key itself was copied.

## 5. Collector output format

The output of a collector may include text from untrusted sources (package
names, `/etc/os-release` in an image, pod names). The format is chosen so
that this text can never be parsed as anything other than what the
collector meant. It uses an existing format, **JSON Lines**, rather than a
custom grammar: its escaping is standardised and strict parsers exist
everywhere.

### 5.1 Contract

A collector is an executable file in a collector directory. Symlinks are
followed. The agent:

- runs collectors one at a time, in byte-wise lexical order of their file
  names, with a timeout (default 30 s);
- runs each with stdin connected to `/dev/null` and the locale set to
  `LC_ALL=C`;
- adds these environment variables:

| Variable | Meaning |
|---|---|
| `SECMON_STATE_DIR` | persistent, writable directory isolated per subject and per collector (`<subject-state-dir>/<collector-name>/`); MUST NOT contain the agent's private key or `seq` file (§7.1) |
| `SECMON_SUBJECT` | the subject being collected for: `self`, or a configured subject ID (§6.2) |
| `SECMON_ASSET_ID` | for `00-identity`, preserved if set by the operator (§4.2); for every subsequent collector, set (replacing any prior value) to the resolved `asset.id` |
| `SECMON_EMIT` | path of the emit helper (§5.4) |

A collector writes records (§5.2) to stdout and diagnostics to stderr. It
exits 0 on success. It MUST NOT emit secrets: no environment dumps, no
credential files, no URLs with credentials in them.

### 5.2 Records

Output is JSON Lines: each line is exactly one JSON object followed by LF.
Each object is one of two records:

```json
{"k":"os.version","v":"26.04"}
{"k":"pkg.inventory","list":["pkg:deb/ubuntu/adduser@3.152?arch=all&distro=ubuntu-26.04","pkg:deb/ubuntu/openssl@3.5.5-1ubuntu3.7?arch=amd64&distro=ubuntu-26.04&upstream=openssl"]}
```

| Member | Type | Rule |
|---|---|---|
| `k` | string | the key; matches `^[a-z0-9][a-z0-9_.-]*$`, at most 200 bytes |
| `v` | string | a scalar value: at most 4 KiB, valid UTF-8, no NUL |
| `list` | array of strings | a multi-valued value: each element follows the `v` rules; at most 25,000 elements and 4 MiB in total |

To bound memory and storage per subject, a collector MUST emit at most 500
keys, and a snapshot MUST contain at most 32 collectors and 2,000 keys in
total.

Every value is a string. Numbers and times are written as decimal strings
and checked against the key registry (§5.5). This avoids JSON number
precision problems.

**Strictness.** The agent MUST reject output that violates any of these:

- each object has exactly `k` plus one of `v` or `list`; any other
  member, or both or neither, is an error;
- no duplicate member names;
- valid UTF-8 throughout (the I-JSON rules, RFC 7493);
- compact objects: a JSON text cannot contain a raw LF, so one line is
  always exactly one record;
- every line, including the last, ends with LF; a missing final LF means
  truncated output;
- no blank lines, no comments.

Common JSON decoders don't enforce all of this by default. Go's
`encoding/json`, for example, silently accepts duplicate member names and
replaces invalid UTF-8. The agent MUST therefore use a strict decoder or
check these rules itself.

### 5.3 Failure handling

**The agent never uses part of a collector's output.** The whole output is
discarded, and the collector's status is `error`, when any of these
happens:

- any line violates §5.2;
- the same key appears twice in one collector's output;
- the output exceeds 16 MiB or 500 keys;
- a non-zero exit, a timeout, or the process being killed.

A failed collector's keys are carried forward unchanged by the server
(§6.5). A failure therefore costs one interval of freshness; it never
costs false "removed" changes or a half-applied state.

### 5.4 Emit helper

Collectors written in `sh` never produce JSON by hand. The agent binary
provides an emit helper, available as `$SECMON_EMIT`:

```sh
"$SECMON_EMIT" kv   os.version "$VERSION_ID"            # one scalar record
"$SECMON_EMIT" list pkg.inventory < purls.txt           # one list record; stdin is LF-separated elements
dpkg-query -W -f '…' | purl-from-dpkg | "$SECMON_EMIT" list pkg.inventory
```

- The helper is part of the static Go binary, so it needs nothing on the
  system (no `jq`) and works on minimal containers, base FreeBSD and
  illumos zones.
- For `list`, stdin is split on LF. An element therefore can't contain an
  LF, which is fine for purls and similar identifiers. Values that may
  contain LF must be passed as arguments.
- The helper itself rejects invalid UTF-8 and NUL. A failing helper call
  makes the collector exit non-zero.
- `secmon-agent run-collector <path> --pretty` runs one collector and
  shows its output in readable form, for debugging.

### 5.5 Typed values

A key registered with a type (§8) has its value checked on the server:

| Type | Format |
|---|---|
| `int` | `-?[0-9]{1,18}` |
| `time` | unix seconds, as `int`; for past-oriented timestamps (`boot.time`, `proc1.started`, `app.deployed_at`, `sync.*.last_attempt`, `sync.*.last_success`), MUST NOT exceed `server_now + max_clock_skew` (default 5 min) |
| `date` | ISO 8601 calendar date `YYYY-MM-DD` (valid Gregorian date) |
| `enum` | one of the registered values |
| `hash` | 64 lowercase hex characters |
| `purl` | a valid Package URL, at most 512 bytes |

A value that fails its type check is rejected (the key keeps its previous
value) and a `value_invalid` event is raised. Unregistered keys are plain
strings.

### 5.6 Ownership

Every key has exactly one **owner**: the (reporter, collector) pair that
set it first.

- Within one agent, if a later collector emits a key that an earlier one
  already emitted, the agent keeps the first value and records the
  conflict in `agent.warnings`.
- On the server, a snapshot that tries to set a key owned by a different
  reporter is refused for that key and raises `key_conflict`.
  Observers avoid such conflicts by design, because their keys are
  namespaced (§6.2).

Ownership is what makes failures safe (§5.3), and it lets several
reporters describe one subject without overwriting each other.

### 5.7 Absence

A key a successful collector no longer emits is **absent**, which is
different from empty. The server closes it ("removed"). A collector that
wants to say "checked, nothing there" MUST emit an explicit value such as
`none`.

## 6. Snapshot protocol

### 6.1 Transport

- The reporter sends `POST /v2/snapshot` over HTTPS, with
  `Content-Type: application/json`. The body MUST be I-JSON (RFC 7493):
  UTF-8, no duplicate member names.
- The reporter authenticates with **mTLS** (§7).
- A bearer token is allowed for development only.

Reporters that aren't agents, such as a service that reports on itself
later on, post the same JSON directly.

### 6.2 Reporters, subjects and grants

A snapshot has one **reporter** (identified by its key, §7) and one
**subject** (`asset_id` in the body).

- **Self-report:** reporter = subject. Always allowed.
- **Anything else** needs a **grant** in the policy (§12.3). A grant has
  one of two roles:

| Role | Used for | Keys stored as | Limit |
|---|---|---|---|
| `primary` | the **inside view**: the system that runs the service reads its status files, version files and lockfiles | the subject's own keys | one primary per subject; a self-reporting subject is its own primary |
| `observer` | the **outside view**: network probes of TLS, HTTP, DNS | `ext.<alias>.<key>`, e.g. `ext.probe-eu1.tls.cert.not_after` | any number |

Rules match observer keys with the `ext.<alias>.` prefix removed, so
`tls_cert_expiring` fires the same way for a self-reported and an observed
certificate. The event records which reporter it came from.

**Services that run on several systems.** If a service runs on several
systems, e.g. behind a load balancer, each instance is its own subject
(`svc:<fqdn>@<system-id-suffix>`) with its system as primary, and
`asset.group=svc:<fqdn>`. Fleet reports then answer "which versions of
this service are running" by group. This keeps one primary per subject.

**Configuration.** An agent reports on extra subjects through its
configuration: one collector directory per subject, and one snapshot per
subject per run.

```toml
[subjects.self]
collectors = "collectors/linux"

[subjects."svc:vulntools.net"]
collectors = "collectors/svc/vulntools"
```

### 6.3 Body

```json
{
  "proto": 2,
  "asset_id": "linux:dmi:4c4c4544-0042-3510-8051-b4c04f4e3732",
  "seq": 42,
  "collected_at": 1792244539,
  "collectors": {
    "00-identity": { "status": "ok",    "ms": 14,  "kv": { "asset.id": "linux:dmi:4c4c…", "asset.kind": "vm" } },
    "30-packages": { "status": "ok",    "ms": 180, "kv": { "pkg.manager": "dpkg", "pkg.inventory.sha384": "9b2e…", "pkg.inventory.count": "412" } },
    "40-logging":  { "status": "error", "ms": 900, "error": "line 17: duplicate member \"k\"", "kv": {} },
    "agent":       { "status": "ok",    "kv": { "agent.version": "0.2.0", "agent.interval": "300" } }
  },
  "lists": { "9b2e…": ["pkg:deb/ubuntu/adduser@3.152?arch=all&distro=ubuntu-26.04", "…"] }
}
```

- **Self-identification:** the body MUST include `asset.id` in some
  collector's `kv`, equal to `asset_id`.
- **Lists:** in `kv`, a list key appears as `<key>.sha384` (the hash) and
  `<key>.count` (the number of elements). The elements travel once in
  `lists`, keyed by the hash. Every entry in `lists` MUST be referenced by
  at least one `*.sha384` key in the same snapshot; unreferenced lists are
  rejected (`400`).
- **The hash** is SHA-384 (96 lowercase hex chars) over the **JCS (RFC 8785)** serialisation of the
  array. JCS fixes the escaping, so every implementation computes the
  same hash. Go's `encoding/json` is *not* JCS-conformant by default: it
  escapes `<`, `>`, `&`, U+2028 and U+2029.
- **Error strings:** `collector.error` MUST be at most 512 bytes, valid
  UTF-8, with no NUL.
- `agent` is a pseudo-collector for the reporter's own keys.
- `collected_at` is the reporter's clock and is informational; snapshots
  whose `collected_at` differs from server time by more than
  `max_clock_skew` (default 5 min) MUST be rejected (`400`). The server's
  receive time is the timestamp for state changes.

**Lists are deduplicated per reporter.** The reporter MAY leave out any
list that the server has previously acknowledged **for that reporter**.
The server MUST track list acknowledgements per `(reporter_id, sha384)`
and MUST NOT treat another reporter's upload as proof that the current
reporter holds the list (otherwise `409` vs `204` acts as a cross-subject
existence oracle). Physical storage may still be deduplicated internally
after verifying each uploaded list's JCS SHA-384. If the server lacks a
per-reporter acknowledgement or the stored list for a referenced
`*.sha384` key, it answers `409 {"missing_lists": [...]}` and the reporter
resends with those lists included.

### 6.4 Sequence

`seq` is per `(reporter, subject)`. It MUST increase by at least 1 on
every snapshot and is kept in an agent-private directory outside
`SECMON_STATE_DIR` (§5.1). If a snapshot arrives with `seq ≤ max_seq`, the
server still accepts it but raises `seq_regressed`. The server MUST retain
`MAX(max_seq, seq)` as the high-water mark so repeated replays or cloned
hosts continue to trigger `seq_regressed`.

### 6.5 Server processing

Before reading a full snapshot body or acquiring any database write lock,
the server MUST enforce **per-reporter rate limits** (default: 1 snapshot
per 30 s, burst 3) and **concurrency limits** (at most 1 in-flight
snapshot per reporter), rejecting excess traffic with `429`.

Each accepted snapshot is applied in one transaction:

1. **Validate** the body: authenticate the reporter and check the grant
   (`403` if none). Check I-JSON, nesting depth, `collected_at` skew,
   body/collector/key/list/error limits (§5.2, §6.3), the ID grammar and
   record rules. Reporters MUST NOT set `srv.*` or `ext.*`, and `x.*` keys
   are rejected unless explicitly allowed by policy (`400`).
2. **Map keys.** If the reporter is an observer, prefix every key with
   `ext.<alias>.`.
3. **Verify and store lists.** Recompute each uploaded list's JCS SHA-384
   on the server (reject `400` on mismatch or unreferenced lists), verify
   per-reporter list acknowledgements (return `409` if missing), enforce
   per-subject list storage quotas (§13), and record new lists and
   per-reporter acknowledgements.
4. **Apply successful collectors.** For each collector with
   `status: ok`, enforce server-authoritative classification (§4.6) and
   `agent.interval` bounds (§9.1), type-check registered keys (§5.5), and
   insert every new or changed key. Then close every key previously owned
   by this `(reporter, collector)` that it no longer reports.
5. **Carry failed collectors forward.** For each collector with
   `status: error`, keep its last known keys unchanged and set
   `agent.collector.<name>=error`.
6. **Handle removed collectors and missing required keys.** If a
   previously seen collector is absent from the snapshot, close its keys
   and raise `collector_removed` (`warn`). If any required key for the
   subject's server-assigned profile (§8.1) is now absent, raise
   `required_key_missing` (`warn`). Missing inventories MUST NOT close
   open vulnerability findings (§11).
7. **Update derived state:** liveness for this `(reporter, subject)` pair
   (§9.1), canary nonces (§10), sync freshness (§9.4). Heavy work such as
   vulnerability matching (§11) MUST run asynchronously outside this
   transaction.
8. **Run the rules** on all changes from steps 4–7, apply per-subject
   event rate limiting (§12.4), and store the resulting events.

Responses:

| Code | Meaning |
|---|---|
| `204` | accepted |
| `400` | invalid body; do not retry |
| `401` / `403` | not authenticated / no grant for this subject |
| `409` | lists missing (for this reporter), resend with them included |
| `413` | body too large (16 MiB) |
| `429` | rate limit or concurrent request limit exceeded; back off |
| `5xx` | server failure; retry with backoff |

**Retries.** On `429`, `5xx` or a network error, the reporter retries with
exponential backoff, capped at its interval. It MUST NOT queue old
snapshots: the next full snapshot replaces them.

## 7. Authentication and enrolment

secmon contains **no certificate authority and no hand-written crypto**.
Issuing certificates is code where subtle bugs become authentication
bypasses. secmon uses only the TLS and signature code of its language's
standard library, and leaves issuing to proven software where issuing is
needed.

The server needs one thing: a mapping from an **authenticated client key**
to a **reporter ID**. Two modes provide it.

### 7.1 Mode 1: pinned keys (default)

This is the SSH/WireGuard model.

1. **Key generation.** The agent generates an **ECDSA P-384** key pair
   on first start (aligned with the December 30, 2026 USG/NSA/NIST PQC
   transition guidance moving off Ed25519 and P-256 toward P-384/P-521
   and CNSA 2.0, D35) and wraps it in a self-signed X.509 certificate,
   created by the standard library and only used to carry the key in TLS.
   Because the server pins `SHA-384(SubjectPublicKeyInfo)`, existing
   Ed25519 reporters remain supported and can migrate zero-downtime via
   `POST /v2/rotate`. The private key never leaves the system and MUST be
   stored in an agent-private directory (`0700`) outside `SECMON_STATE_DIR`
   so collectors cannot read it (§5.1).
2. **TLS.** The server enforces **TLS 1.3 only** with **hybrid post-quantum
   key exchange** (`SecP384r1MLKEM1024`, CNSA 2.0-aligned P-384 + ML-KEM-1024,
   no classical-only downgrade) and requests a client certificate
   without checking a CA chain. It identifies the reporter by the **SHA-384
   of the certificate's SubjectPublicKeyInfo** (the SPKI pin).
3. **Enrolment.** On first contact the agent calls `POST /v2/enrol
   {"token": "…", "asset_id": "…"}` over that TLS connection. If the token
   allows that ID, the server records `asset_id → SPKI pin`, applies the
   token's server-authoritative classification (§4.6), and raises
   `reporter_enrolled` (`info`). The agent MUST discard or delete single-use
   and bootstrap enrolment tokens immediately after successful enrolment.
4. **First enrolment fixes the ID.** Pinning a new key to an ID that
   already has one needs a token issued explicitly as `re-enrol` (which
   raises `reporter_reenrolled`, `warn`), so a leaked token can't take
   over an existing subject.
5. **Rotation.** The agent calls `POST /v2/rotate {"new_spki": "…"}`,
   authenticated with its current key. The server allows **at most one**
   pending rotation key per reporter with a short TTL (default 24 h),
   rejects additional rotation requests while one is pending, and raises
   `reporter_key_rotated` (`warn`, with `change.new="pending:<spki>"`).
   Both pins are accepted until the first connection with the new key
   (which promotes the pin, removes the old pin, and raises
   `reporter_key_rotated` with `change.new="active:<spki>"`) or until the
   pending pin expires.
6. **Revocation.** Delete the pin. The server is the only relying party,
   so no CRL or OCSP is needed.
7. **Garbage collection.** Pins of subjects that are `gone` (ephemeral
   containers) are removed after a retention period (§13).

### 7.2 Mode 2: external CA

Clients present certificates from an existing CA. Examples:

- **step-ca**: its one-time token provisioners work like enrolment
  tokens, and `step ca renew` handles renewal;
- **Vault / OpenBao PKI**;
- **SPIFFE/SPIRE** for workloads.

The server trusts the CA's root and reads the reporter ID from the URI SAN
`tag:uraeus.com,2026:secmon/asset/<asset.id>`, a tag URI (RFC 4151), which
is the standard way to mint identifiers under a domain you own without
registering a URN namespace. A mapped SPIFFE ID is also accepted. Grants and
revocation still live on the server.

### 7.3 Enrolment tokens

A token has:

- a **scope**: one exact `asset.id`, or a pattern plus server-authoritative
  attributes (`group`, `lifecycle`, `profile`, `kind`, `support_tier`), e.g.
  `container:docker:*` in group `web/frontend`;
- an **expiry**;
- a **use count**: one for VMs; many for ephemeral containers;
- **quotas** (required for reusable tokens): a `max_active_subjects` cap
  and an enrolment rate limit, enforced alongside per-IP rate limits on
  `POST /v2/enrol`.

Config management, cloud-init or a container secret delivers the token.
Tokens are stored on the server only as hashes.

**Ephemeral containers use scoped, reusable group tokens.** What a leaked
group token allows:

- anyone holding it can enrol *new* fake instances in its scope and group,
  up to the token's `max_active_subjects` cap and enrolment rate limit;
- it can't take over existing subjects (item 4 of §7.1), can't reach other
  groups, and can't exhaust server storage via unbounded Sybil enrolments.

The worst case is bounded false instances in one group: noise, or false
"all is well" reports within that group's cap.

Stronger options, when the platform offers them:

| Option | How it works | Security | Setup | Platforms |
|---|---|---|---|---|
| per-instance one-time tokens | the deploy tool mints a token per container | single-use | a hook in every deploy path | all, given that integration |
| Kubernetes service-account tokens | short-lived, audience-bound JWTs, verified against the cluster's OIDC issuer | no secret in the image | moderate | Kubernetes |
| SPIFFE/SPIRE (mode 2) | platform-attested workload certificates | no secrets at all | heavy | Linux-first |

### 7.4 Server certificate and TLS termination

The server's own HTTPS certificate comes from ACME (e.g. Let's Encrypt) or
an operator-provided certificate (ECDSA P-384 recommended; D35). Agents
verify it against the system's trust store, or against a CA file or pinned
SPKI given at install time.

**Direct mTLS termination.** Because Mode 1 requires inspecting arbitrary
self-signed client certificates for their SPKI pin, the reporter ingress
listener MUST terminate mTLS directly in `secmon-server` (or sit behind an
L4 TCP passthrough proxy). It MUST NOT rely on an L7 HTTP reverse proxy
that terminates TLS and forwards client identity in HTTP headers. A
reverse proxy MAY still front the separate operator/UI listener (§7.5).

### 7.5 Plane separation (reporter vs. read/admin)

The server MUST strictly separate the **reporter ingress plane** from the
**read and administration plane**, preferably on separate network
listeners:

| Plane | Endpoints | Authentication |
|---|---|---|
| **Reporter ingress** (write-only) | `POST /v2/snapshot`, `POST /v2/enrol`, `POST /v2/rotate` | Reporter mTLS (Modes 1–2) or enrolment token |
| **Read & LLM** (read-only) | `GET /v2/summary`, `/v2/conditions`, `/v2/assets`, `/v2/events`, `/v2/vulns`, `/v2/diff`, `/v2/openapi.json`, MCP (`/v2/mcp` or stdio), HTML UI, list/SBOM exports (§14) | Read-only operator or LLM-agent credentials (dedicated API tokens, optionally group-scoped; OIDC/reverse-proxy auth; or localhost-only binding) |
| **Admin** (mutating) | Token minting, pin revocation, reclassification, VEX triage, policy reload | Local CLI over a `0600` Unix domain socket (`secmon-server admin …`); no network listener by default (NEVER exposed to reporters or LLM/MCP tokens) |

By default the server binds two network listeners: `-ingress-listen :8443`
(direct mTLS, write-only reporter plane) and `-read-listen 127.0.0.1:8080`
(read-only API, HTML UI, and `/v2/mcp`, fronted by a reverse proxy/OIDC or
private tunnel when remote access is needed).

A reporter's pinned client key or Mode 2 workload certificate MUST NEVER
grant access to read endpoints (`/v2/assets`, `/v2/events`, UI, MCP,
exports) or administrative operations. Likewise, read-only tokens used by
LLMs or dashboards MUST NEVER grant administrative mutations. A
compromised monitored host therefore cannot use its secmon credentials to
perform reconnaissance on the rest of the fleet, nor can an LLM hijacked
by prompt injection alter monitoring configuration (§14.4).

## 8. Key namespace

Key names follow the **OpenTelemetry semantic conventions** where OTel
defines an attribute with the same meaning. The semconv release is pinned
in the key registry, and only stable OTel attributes are adopted. Where
OTel has nothing that fits, the key is secmon's own.

| Prefix | Origin | Owner | Contents |
|---|---|---|---|
| `asset.` | secmon | identity collector | identity and classification (§4) |
| `id.` | secmon | identity collector | identity hints (§4.4) |
| `host.` | OTel | identity collector | `host.name`, `host.arch` |
| `os.` | OTel (+ `os.id`) | OS collector | operating system |
| `container.`, `k8s.` | OTel | identity collector | container and Kubernetes facts |
| `virt.` | secmon | identity collector | hypervisor |
| `boot.`, `proc1.` | secmon | boot collector | boot identity and time |
| `kernel.` | secmon | OS collector | kernel |
| `pkg.` | secmon | package collector | OS package inventory, pending reboot, native audit |
| `service.` | OTel | service collector | `service.name`, `service.version` |
| `app.` | secmon | service collector | commit, deploy time, dependencies |
| `sync.` | secmon | service collector | upstream data sources (§8.3) |
| `tls.`, `http.`, `dns.` | secmon | service collector or observer | endpoint facts |
| `log.` | secmon | logging collector | logging posture and canary |
| `agent.` | secmon | agent | version, interval, collector status, warnings |
| `ext.<alias>.` | secmon | server, for observers | observed keys (§6.2) |
| `srv.` | secmon | server | derived state (§9) |
| `x.` | secmon | anyone | experiments; disabled by default unless allowed by policy (and capped per subject); no rules, no type checks, no stability guarantee |

### 8.1 System keys

The "Req" column says which profile must provide the key: `S` = system,
`V` = service, `A` = all.

| Key | Type | Req | Meaning |
|---|---|---|---|
| `asset.id`, `asset.id_source`, `asset.kind`, `asset.profile`, `asset.lifecycle` | str/enum | A | §4 |
| `asset.group`, `asset.parent`, `asset.previous_id` | str | | §4.5, §4.6 |
| `asset.support_tier` | enum | | `standard lts esm elts eus`; server-authoritative (§4.6, §9.6) |
| `host.name` | str | S | `uname -n` (OTel, emitted by `00-identity`) |
| `host.arch` | enum | S | OTel values: `amd64 arm64 arm32 ppc64 s390x x86 …` (normalized from `uname -m`, emitted by `00-identity`) |
| `kernel.machine` | str | | raw `uname -m` (emitted by `20-os`) |
| `virt.type` | str | | hypervisor, if a VM |
| `container.id` | str | | (OTel) |
| `container.runtime` | str | | `docker podman containerd lxc …` |
| `container.image.name` | str | | image reference (OTel) |
| `container.image.digest` | str | | `sha256:…` |
| `boot.id` | str | S | changes on every boot of the kernel this subject runs on |
| `boot.time` | time | S | when that kernel booted |
| `proc1.started` | time | | start of PID 1 in this subject's namespace |
| `os.type` | enum | S | OTel values: `linux freebsd solaris …`; illumos reports `solaris` |
| `os.id` | str | S | distribution: `ubuntu`, `debian`, `alpine`, `freebsd`, `smartos`, `omnios` |
| `os.name` | str | | e.g. `Ubuntu` (OTel) |
| `os.version` | str | S | e.g. `26.04`, `14.3-RELEASE-p2` (OTel) |
| `os.description` | str | | human-readable, e.g. `Ubuntu 26.04.1 LTS` (OTel) |
| `os.support_end` | date | | optional hint from `/etc/os-release` `SUPPORT_END` (§9.6) |
| `kernel.name`, `kernel.release` | str | S | `uname -s`, `uname -r` |
| `kernel.version` | str | | `uname -v` |
| `pkg.manager` | enum | S | `dpkg rpm apk pkg pkgsrc ips none` |
| `pkg.inventory` | list of purl | S¹ | §8.2 |
| `pkg.reboot_required` | enum | | `yes no` |
| `pkg.audit` | list | | native audit output, one finding per element |
| `log.syslog`, `log.forwarder` | str | S | running daemon, or `none` |
| `log.auditd` | enum | | `running stopped` |
| `log.canary.nonce` | str | S | §10; volatile |
| `log.canary.submitted` | enum | S | `yes no` |
| `log.canary.local` | enum | | `found absent`: the previous canary is in the local journal or syslog file (§10) |
| `agent.version`, `agent.interval` | str/int | A | interval in seconds; `0` = run once (cron) |
| `agent.collector.<name>` | enum | A | `ok error` |
| `agent.warnings` | str | | `;`-separated |

¹ Unless `pkg.manager=none`.

### 8.2 Package and dependency inventories

Inventories are **lists of Package URLs (purls)**, sorted byte-wise:

| Source | purl |
|---|---|
| dpkg | `pkg:deb/<os.id>/<name>@<version>?arch=<arch>&distro=<os.id>-<os.version>`, plus `upstream=<source-package>` when the source package differs from the binary one (the convention syft uses) |
| rpm | `pkg:rpm/<vendor>/<name>@<version>-<release>?arch=<arch>&epoch=<n>&distro=<os.id>-<os.version>` |
| apk | `pkg:apk/alpine/<name>@<version>?arch=<arch>&distro=alpine-<os.version>` |
| FreeBSD pkg, pkgsrc, IPS | the registered purl type if the purl spec has one when this is implemented; otherwise `pkg:generic/<os.id>/<name>@<version>` |
| application dependencies | the ecosystem's purl type: `npm`, `pypi`, `golang`, `cargo`, `composer`, `gem`, `maven` |

Why purl:

- it is the identifier OSV, SBOM formats (CycloneDX, SPDX) and scanners
  already use;
- it has its own percent-encoding, so an element never contains whitespace
  or delimiters that could be misread;
- the Debian/Ubuntu source package, which advisories are keyed by, travels
  in the `upstream` qualifier.

The server can export any inventory as a CycloneDX or SPDX document.

### 8.3 Service keys

None of these is required; services report what they can. Only the `A`
keys of §8.1 are required.

| Key | Type | Meaning |
|---|---|---|
| `service.name`, `service.version` | str | e.g. `vulntools`, `2.4.1` (OTel) |
| `app.commit` | str | VCS revision |
| `app.deployed_at` | time | when this version went live |
| `app.deps` | list of purl | runtime dependencies (from the lockfile) |
| `app.deps_dev` | list of purl | development dependencies, kept separate so they can be weighted differently |
| `sync.<source>.status` | enum | `ok error` for the last attempt |
| `sync.<source>.error` | str | short error class: `http_503`, `timeout`, `parse`, `auth`, … No URLs, no secrets. |
| `sync.<source>.last_attempt` | time | volatile |
| `sync.<source>.last_success` | time | volatile |
| `sync.<source>.records` | int | records held after the last successful sync |
| `sync.<source>.upstream_version` | str | what was synced: ETag, Last-Modified, serial, cursor |
| `tls.cert.sha384` | hash | leaf certificate fingerprint |
| `tls.cert.not_after` | time | expiry |
| `tls.cert.issuer` | str | issuer DN |
| `tls.cert.sans` | list | DNS names |
| `http.status` | int | status code of the health URL |
| `http.server` | str | `Server` header |
| `http.hsts` | enum | `yes no` |
| `dns.a`, `dns.aaaa` | list | addresses |

`<source>` names an upstream data source and is a single key segment
(`[a-z0-9_-]+`), e.g. `nvd`, `osv`, `cisa-kev`.

**Volatile keys** (`last_attempt`, `last_success`) change on every run. The
server keeps only their latest value, so that history stays meaningful,
and derives freshness from them (§9.4).

**Where service state comes from.** A collector on the host that runs the
service gathers the service's state and reports it as primary (§6.2). It
reads, in order of preference:

| # | Source | When | Example |
|---|---|---|---|
| 1 | **the service's own API**, called on the local interface | the service already exposes the state | vulntools.net: sync status lives in its PostgreSQL database and is exposed through its API |
| 2 | **a status file** the service writes after each sync and deploy | the service has no API, or syncs run from cron | `/var/lib/<app>/secmon-status.jsonl` |
| 3 | version files, lockfiles, package metadata | always, for `service.version`, `app.commit`, `app.deps` | `package-lock.json`, `go.sum`, `composer.lock` |

Rules:

- **Read the API, not the database.** The API is the service's contract;
  its schema can change without breaking the collector, and the collector
  holds no database credentials.
- **Treat local service responses as untrusted.** Collectors calling a
  local service API MUST enforce strict request timeouts, cap response
  body size, and disable HTTP redirects, so a compromised service cannot
  hang the collector or trigger SSRF.
- **If the API needs authentication**, the collector uses a read-only
  token stored in its configuration, readable only by the agent's user.
  This is a credential for the subject itself, on the same system, so it
  does not conflict with §12.4 (no credentials for external systems).
- **Map the service's own representation.** A service-specific collector
  (e.g. `collectors/svc/vulntools/`) translates the API's response to
  `sync.<source>.*` keys. The service doesn't need to change.
- **New services (e.g. vivantrural.com) SHOULD expose their state** in
  the record format of §5.2, through a local API endpoint or a status
  file. The generic `svc-records` collector then passes it through with
  the strict checks of §5.2 and no service-specific code.

In every case the service needs no network access to secmon and no
client library.

### 8.4 Platform sources

| Key | Linux | FreeBSD | illumos / SmartOS |
|---|---|---|---|
| `boot.id` | `/proc/sys/kernel/random/boot_id` | hash of `kern.boottime` + host ID | hash of `kstat unix:0:system_misc:boot_time` + `hostid` |
| `boot.time` | `btime` in `/proc/stat` | `sysctl -n kern.boottime` | `kstat -p unix:0:system_misc:boot_time` |
| `os.*` | `/etc/os-release` | `freebsd-version -u`; kernel via `-k` | `/etc/release`; SmartOS `uname -v` (platform image) |
| `pkg.inventory` | `dpkg-query`, `rpm -qa`, `apk list -I` | `pkg query` | `pkg_info` (pkgsrc), `pkg list` (IPS) |
| `pkg.audit` | – | `pkg audit -F` | `pkg_admin audit` |
| guests | – | `jls` | `vmadm list`, `zoneadm list` |

FreeBSD and illumos have no kernel boot UUID. There, `boot.id` is derived
from the boot time plus a host identifier, so it still changes exactly on
reboot.

## 9. Derived state

The server writes `srv.*` keys into the same state store, so derived and
reported state go through the same history and rules. Time-based derived
state is re-evaluated on every sweep, not only when a snapshot arrives,
because certificates expire and syncs go stale without anything being
reported. All thresholds come from the policy (§12.3) and can be set per
selector.

### 9.1 Liveness

Liveness is tracked for each `(reporter, subject)` pair:

| Pair | Key |
|---|---|
| primary reporter (self or `primary` grant) | `srv.liveness` |
| observer | `srv.ext.<alias>.liveness` |

- **Expected interval:** bounded by policy (`default_interval` default 5
  min, `min_interval` default 30 s, `max_interval` default 15 min, all
  overridable per selector). If `agent.interval` is above 0 and within
  `[min_interval, max_interval]`, it is used; otherwise the policy default
  applies. A reporter claiming an `agent.interval` above `max_interval`
  MUST NOT stretch the silence deadline and raises `classification_drift`
  (`warn`).
- **Transitions:** a pair becomes `silent` (if its server-authoritative
  `asset.lifecycle` is `long`) or `gone` (if `ephemeral`) when nothing has
  arrived for `silent_after` × the expected interval (default 3). Any
  snapshot sets it back to `alive`.
- **Services with only observers** take `srv.liveness` from their
  observers: `alive` if at least one observer pair is alive.

### 9.2 Log canary: `srv.canary`

Values are `ok` and `missing` (§10). It is evaluated for every
`profile=system` subject while `srv.liveness=alive` (so that a silent
system doesn't raise two events), regardless of whether `log.canary.*`
keys appear in the latest snapshot.

### 9.3 TLS expiry: `srv.tls.expiry`

The value is computed from `tls.cert.not_after`, from either the subject's
own key or an observer's:

| Value | When |
|---|---|
| `ok` | more than `tls_warn_days` (default 21) left |
| `soon` | less than that left |
| `expired` | past `not_after` |

### 9.4 Sync freshness: `srv.sync.<source>.freshness`

A sync that fails reports `status=error`. A sync that has **stopped**
(cron job removed, process hung) reports nothing at all: its last values
simply stay. Freshness catches the second case:

| Value | When |
|---|---|
| `ok` | `now − last_success` ≤ `sync_max_age` |
| `stale` | older than that; or `last_success` absent and `last_attempt` older than `sync_max_age`; or a policy-expected `<source>` is absent |

`sync_max_age` is set per source in the policy (default 25 h, which suits
daily syncs). Freshness is only evaluated while the service's liveness is
`alive`. Future-dated `last_success` / `last_attempt` values are rejected
at ingest (§5.5).

### 9.5 Vulnerabilities: `srv.vuln.*`

Covered in §11.

### 9.6 Base OS support lifecycle: `srv.os.*`

The server tracks the end-of-support (EOL) date for each `profile=system`
subject's base OS so upcoming or past end-of-life releases are visible
across the fleet and raise events on time.

- **Data source:** the server syncs an OS lifecycle dataset (e.g.
  `endoflife.date` release data or an operator-provided lifecycle table)
  as a server sync source (`sync.endoflife.*`), so a stale lifecycle feed
  raises `sync_stale` like any other sync (§9.4).
- **Resolution:** for each system subject, the server looks up
  `(os.id, os.version)` together with the subject's server-authoritative
  `asset.support_tier` (§4.6):
  - `standard`: vendor standard / active support end date (default);
  - `lts` / `esm` / `elts` / `eus`: extended or paid security-support end
    date when the lifecycle dataset defines one for that release (e.g.
    Ubuntu Pro ESM, Debian LTS/ELTS, RHEL EUS).
  - If the lifecycle dataset has no entry for `(os.id, os.version)`, the
    server MAY fall back to the reporter's `os.support_end` hint from
    `/etc/os-release` (recording the source as `hint` rather than `feed`).
  - Rolling releases (e.g. Arch, Debian testing/sid) and SmartOS platform
    images have no fixed calendar EOL date and resolve to `unknown`.
- **Derived keys:**
  - `srv.os.eol_date`: ISO 8601 date (`YYYY-MM-DD`) of final support for
    the subject's `asset.support_tier`, or `unknown`.
  - `srv.os.support_status`: evaluated on snapshot ingest and on every
    sweep against `os_eol_warn_days` (default 90 days, configurable per
    selector in policy):

| Value | When |
|---|---|
| `supported` | `srv.os.eol_date` is known and more than `os_eol_warn_days` in the future |
| `eol_soon` | `srv.os.eol_date` is within `os_eol_warn_days` (inclusive) and not yet passed |
| `eol` | server UTC date is past `srv.os.eol_date` |
| `unknown` | `(os.id, os.version)` has no fixed EOL date or is unrecognized |

For FreeBSD (`os.version` like `14.3-RELEASE-p2`), the server normalizes
the patch level (`14.3`) when matching minor-release support dates.

## 10. Logging status

"Logging works" has two parts.

**1. Posture**, reported by the system: which syslog daemon, auditd and
forwarder are running (`log.*`). This is cheap but self-reported, and it
can't tell whether logs actually leave the system.

**2. Delivery**, checked by the server with a canary:

1. **Emit.** Every run, the logging collector creates a 128-bit random
   nonce. It logs exactly `secmon-canary nonce=<32 lowercase hex>` through
   the platform's normal syslog interface (RFC 5424 app-name
   `secmon-canary`, facility `user`, severity `notice`), and reports
   `log.canary.nonce` and `log.canary.submitted`.
2. **Return.** The canary must come back to the server through the real
   logging pipeline. Ways considered:

| Way | How | Proves | Needs | Weakness | Status |
|---|---|---|---|---|---|
| **query out** | the server asks the log store which canary nonces it holds, through a **log-store adapter** implementing "nonces seen between *t₀* and *t₁*" | the canary is in the real store | a read-only token; one small adapter per store (Axiom APL, Loki LogQL, Elasticsearch/OpenSearch search) | query cost and rate limits; ingest delay lengthens the grace period | **primary** |
| **syslog in** | the server listens for RFC 5424 syslog (UDP; TCP with octet-counting framing per RFC 6587; TLS per RFC 5425) | the system's forwarder works and can reach secmon | the forwarder sending a second copy to secmon; nothing else | doesn't prove the logs reached the real store | **default when there is no queryable store** |
| **local check** | the collector persists the last submitted nonce in its per-collector state dir, searches the local journal or syslog file for that previous nonce on the next run, and reports `log.canary.local=found\|absent` | logging works on the system itself | nothing | proves nothing beyond the system; lags by one interval | **diagnostic**: tells whether a missing canary failed on the system or in the pipeline |
| HTTP in | a log-store monitor calls `POST /v2/canary {"nonce": "…", "via": "…"}`, authenticated like a reporter | the canary is in the store | an alerting feature that runs per event; secmon reachable *from* the store | a cloud store must reach secmon over the internet; monitor delay; payload shapes differ | supported, not recommended |
| absence alert in the store | a store monitor fires when a system's canaries stop | the canary is in the store | store monitors only | can't alert for a system it has never seen; result is outside secmon's state | not used |
| forwarder metrics | Vector/Fluent Bit sent and failed counters | the forwarder believes it works | forwarder support | self-reported | MAY be collected as posture (`log.forwarder.*`) |

   Query out is primary because it is the only way that is both end to
   end and outbound-only: secmon never has to be reachable from a cloud
   log store.

   **Query-out safety:** log-store adapters MUST use static query
   templates parameterized only by server timestamps (*t₀*, *t₁*)—NEVER
   interpolating reporter-supplied values (`asset.id`, `host.name`, etc.)
   into log-store queries—and extract `nonce=[0-9a-f]{32}` server-side.

   **Syslog-in isolation:** because the syslog listener is unauthenticated,
   it MUST NOT write unknown nonces directly to the database. It MUST only
   mark already-pending canary rows as received, storing early arrivals in
   a small, fixed-size in-memory ring buffer with a short TTL (e.g. 5 min)
   until the matching snapshot arrives. The listener MUST enforce packet
   and line size bounds, rate limits, TCP connection caps and read
   timeouts.

   A received message (syslog in, query results) is matched only on the
   token `nonce=[0-9a-f]{32}` after `secmon-canary`; everything else in it
   is ignored.

   When the status is `missing`, the `canary_missing` event says where the
   canary was last seen: `local` (written on the system but not
   delivered) or `none` (never written; look at the system's syslog).

3. **Evaluation.** For every `profile=system` subject with
   `srv.liveness=alive`, take the subject's newest canary that has either
   been received or is older than `canary_grace` (default 2 min; with
   query adapters at least the store's ingest delay plus the polling
   interval). The status is `ok` **only if** such a canary exists, was
   received, **and** was issued within `canary_max_age` (default
   `silent_after × expected_interval + canary_grace`); otherwise it is
   `missing`. This ensures a compromised host cannot keep `srv.canary=ok`
   by omitting `40-logging` or stopping canary emission. A canary may
   arrive before the snapshot that announces it.
4. **Nonces are secret until they arrive.** The syslog listener is
   unauthenticated, so anyone who knew a nonce in advance could fake its
   delivery. `log.canary.nonce` is therefore a volatile key: the server
   keeps only its latest value and never exposes it through the API or
   reports.

`log.canary.submitted=yes` only means `logger` exited 0. It does that even
when nothing is listening on `/dev/log`, so delivery is the check that
counts.

## 11. Vulnerabilities (planned)

Matching happens on the server, so advisory data updates in one place and
reporters stay small. Findings use the **OSV** schema's identifiers and
fields.

| Inventory | Advisory source | Version comparison |
|---|---|---|
| `pkg:deb` | OSV (`Debian:<n>`, `Ubuntu:<n>[:LTS]`), by source package (`upstream`) | dpkg |
| `pkg:rpm` | OSV / vendor OVAL | rpm |
| `pkg:apk` | OSV (`Alpine:v<n>`) | apk |
| FreeBSD | VuXML | pkg |
| pkgsrc (SmartOS) | `pkg-vulnerabilities` | pkgsrc |
| `app.deps` | OSV, by purl | per ecosystem |
| container image | the inventory per `container.image.digest`, matched as above | – |

**secmon's own syncs.** The server syncs advisory data itself, and reports
those syncs as its own subject with the `sync.*` keys of §8.3. A stale
advisory database then raises the same `sync_stale` event as any other
service.

**Cross-check.** Native audit output (`pkg.audit`), where present, is kept
as a cross-check. When it disagrees with the server's own matching, the
server raises `vuln_mismatch`.

**Prioritisation: KEV first, then CVSS.** Each finding's severity is
decided in this order:

| # | Condition | Severity |
|---|---|---|
| 1 | the CVE (or any alias) is in the **CISA Known Exploited Vulnerabilities** catalog | `crit` |
| 2 | CVSS base score ≥ `cvss_warn` (default 7.0, i.e. High and Critical) | `warn` |
| 3 | anything else, including findings with no CVSS score | `info` |

Details:

- **CVSS** comes from the advisory's OSV `severity` vector (v3.1 or v4.0;
  v4.0 preferred when both exist). If OSV has none, it comes from NVD. The
  score is computed from the vector with an existing CVSS library, not
  with hand-written scoring code.
- **Distribution ratings** (Debian/Ubuntu priority) and EPSS are kept in
  the finding as information. They don't decide severity.
- **Policy** (§12.3) can override severities, as for any event.
- **The KEV catalog is a sync source** of the server (`sync.cisa-kev.*`),
  so a stale catalog raises `sync_stale` like any other.
- **A finding can become exploited later.** When a CVE is added to KEV,
  every existing finding for it raises **`vuln_exploited`** (`crit`), even
  though nothing on the subject changed.

Output, storage and execution:

- **Asynchronous isolation:** matching MUST run asynchronously outside the
  snapshot ingest transaction in a bounded worker pool with per-subject
  timeouts, deduplicating purls before version comparison so an adversarial
  inventory cannot block ingestion for other subjects.
- **Normalized findings store:** in addition to derived `srv.vuln.*`
  state, the server stores active findings in normalized relational tables
  (`findings` keyed by `(subject, vuln_id, purl)` plus `vuln_aliases`
  mapping `vuln_id` → `alias`, including `CVE-*` IDs). This allows fast
  per-asset CVE reports and fleet-wide lookups ("which assets have
  CVE-2026-XXXX?") through the Read API (§14.1) without scanning JSON
  blobs.
- **CVE projection:** OSV findings use advisory IDs (`DSA-*`, `USN-*`,
  `GHSA-*`, `UBUNTU-CVE-*`, etc.) with CVE identifiers in `aliases`. A
  subject's reported **CVE set** is the deduplicated union of `CVE-*`
  identifiers across `id` and `aliases` of its active findings; advisories
  without a CVE remain queryable by their advisory ID.
- **Derived summary state:**
  - `srv.vuln.count.<severity>`: int (count of open findings per severity:
    `crit`, `warn`, `info`).
  - `srv.vuln.cve_count`: int (count of distinct open `CVE-*` IDs).
  - `srv.vuln.findings`: a list with one compact JSON object per finding:
    `{"id","aliases","purl","fixed","severity","kev","kev_added","cvss","cvss_vector","distro_priority","epss"}`.
- **Triage / VEX (optional):** operators MAY attach server-side triage
  annotations (`not_affected`, `accepted`, `mitigated`, with justification
  and optional expiry, aligned with OpenVEX) via the admin plane (§7.5).
  Triaged findings remain recorded and auditable, are excluded from active
  firing alert counts, and automatically re-open on expiry or KEV
  escalation.
- **Scope caveats:** inventory matching covers OS packages
  (`pkg.inventory`) and declared application lockfiles (`app.deps`).
  Standalone unmanaged binaries outside package managers/lockfiles require
  explicit SBOM/inventory collection. Similarly, a newly patched kernel
  package in `pkg.inventory` does not clear exposure until reboot;
  `pkg.reboot_required` and `kernel.release` provide that signal.
- **Events:** findings are diffed whenever an inventory changes *or* the
  advisory data changes (OSV, NVD, KEV). New findings raise `vuln_new`;
  findings that go away raise `vuln_fixed`, with the cause (package
  change, or advisory update). If `pkg.inventory` disappears (e.g.
  collector omitted or `pkg.manager` flipped to `none`), existing findings
  MUST NOT be marked `vuln_fixed`; they remain open alongside
  `collector_removed` or `required_key_missing`.

## 12. Events

### 12.1 Envelope: CloudEvents 1.0

Events are **CloudEvents 1.0** in structured JSON mode:

```json
{
  "specversion": "1.0",
  "id": "19",
  "source": "https://secmon.example/",
  "type": "com.uraeus.secmon.reboot",
  "subject": "linux:dmi:4c4c4544-0042-3510-8051-b4c04f4e3732",
  "time": "2026-10-17T14:31:36Z",
  "datacontenttype": "application/json",
  "data": {
    "severity": "info",
    "reporter": "linux:dmi:4c4c4544-0042-3510-8051-b4c04f4e3732",
    "detail": "booted 2026-10-17T14:31:03Z (previous boot 2026-10-17T13:42:19Z)",
    "change": { "key": "boot.id", "old": "8a45…", "new": "1111…" },
    "condition": null
  }
}
```

- **`id`** increases monotonically per server, so consumers tail events
  with `GET /v2/events?since=<id>`.
- **`type`** is `com.uraeus.secmon.<event type>`, reverse-DNS as
  CloudEvents recommends.
- **`severity`** is `info`, `warn` or `crit`, after the policy has been
  applied (§12.3). `suppress`ed events are stored but not delivered.
- **`condition`** is set for events that open or close a condition:
  `{"id": "<subject>/<condition>", "state": "firing" | "resolved"}`, e.g.
  `canary_missing` → `firing`, `canary_recovered` → `resolved`. Alerting
  tools use it to deduplicate and to close incidents. It maps directly to
  Alertmanager alerts, PagerDuty dedup keys, and similar mechanisms in log
  platforms' monitors.
- **`detail`** is a human-readable summary (capped at 1 KiB) and contains
  reporter-supplied text. Consumers MUST treat it as untrusted (§14.4,
  §15). Machine consumers SHOULD use `change` and `condition`.
- **Rules** are keyed by state key or key prefix, after the `ext.<alias>.`
  prefix has been removed. A change with no rule is still in the history;
  it just doesn't raise an event.
- **First sight:** a key's first appearance does not raise an event,
  unless the rule says it should (e.g. `reboot_required`,
  `canary_missing`).

### 12.2 Catalogue

These are the default severities; the policy can change any of them.
"Condition" names the condition an event opens (`▲`) or closes (`▼`).

| Type | Default | Condition | Trigger |
|---|---|---|---|
| `asset_new` | info | | first snapshot for a subject |
| `asset_silent` | warn | ▲ `liveness` | a liveness pair → `silent` |
| `asset_gone` | info | | a liveness pair → `gone` |
| `asset_returned` | info | ▼ `liveness` | a liveness pair `silent`/`gone` → `alive` |
| `reboot` | info | | `boot.id` changed (not a container) |
| `host_reboot` | info | | `boot.id` changed, `asset.kind=container` |
| `container_restarted` | info | | `proc1.started` changed, `asset.kind=container` |
| `boot_time_regressed` | warn | | §4.7 |
| `kernel_changed` | info | | `kernel.release` changed |
| `os_upgraded` | info | | `os.version` changed |
| `os_changed` | warn | | `os.id` changed |
| `os_eol_soon` | warn | ▲ `os_eol` | `srv.os.support_status` → `eol_soon` (§9.6) |
| `os_eol` | crit | ▲ `os_eol` | `srv.os.support_status` → `eol` (§9.6) |
| `os_supported` | info | ▼ `os_eol` | `srv.os.support_status` `eol_soon`/`eol` → `supported` (§9.6) |
| `packages_changed` | info | | `pkg.inventory.sha384` changed; detail lists added/removed/changed |
| `reboot_required` | warn | ▲ `reboot_required` | `pkg.reboot_required` → `yes` (▼ on `no` or reboot) |
| `app_deployed` | info | | `service.version` or `app.commit` changed |
| `deps_changed` | info | | `app.deps.sha384` changed; detail as for packages |
| `sync_failed` | warn | ▲ `sync.<source>` | `sync.<source>.status` → `error` |
| `sync_recovered` | info | ▼ `sync.<source>` | `sync.<source>.status` `error` → `ok` |
| `sync_stale` | warn | ▲ `sync_fresh.<source>` | `srv.sync.<source>.freshness` → `stale` |
| `sync_fresh` | info | ▼ `sync_fresh.<source>` | `stale` → `ok` |
| `upstream_changed` | info | | `sync.<source>.upstream_version` changed; detail has the record count before and after |
| `tls_cert_changed` | info | | `tls.cert.sha384` changed |
| `tls_cert_expiring` | warn | ▲ `tls_expiry` | `srv.tls.expiry` → `soon` |
| `tls_cert_expired` | crit | ▲ `tls_expiry` | `srv.tls.expiry` → `expired` (▼ on `ok`) |
| `logging_changed` | info/warn | | `log.syslog`, `log.auditd` or `log.forwarder` changed; warn if it becomes `none`/`stopped` |
| `canary_missing` | warn | ▲ `canary` | `srv.canary` → `missing` |
| `canary_recovered` | info | ▼ `canary` | `srv.canary` `missing` → `ok` |
| `identity_drift` | warn | | an `id.*` hint changed |
| `classification_drift` | warn | | reporter attempted to change server-authoritative classification or exceed `max_interval` (§4.6, §9.1) |
| `seq_regressed` | warn | | §6.4 |
| `key_conflict` | warn | | §5.6 |
| `value_invalid` | warn | | §5.5 |
| `collector_failed` | warn | ▲ `collector.<name>` | `agent.collector.*` → `error` |
| `collector_removed` | warn | ▲ `collector.<name>` | a previously seen collector was omitted from the snapshot (§6.5) |
| `collector_recovered` | info | ▼ `collector.<name>` | `agent.collector.*` `error`/removed → `ok` |
| `required_key_missing` | warn | ▲ `required.<key>` | a required key for the subject's profile is absent (§6.5, §8.1) |
| `subject_throttled` | warn | ▲ `throttled` | subject exceeded its event or state-churn quota (§12.4, §13) |
| `reporter_enrolled` | info | | a new SPKI pin was enrolled for a reporter (§7.1) |
| `reporter_reenrolled` | warn | | an existing reporter was re-enrolled with a new SPKI pin (§7.1) |
| `reporter_key_rotated` | warn | | a reporter requested (`change.new="pending:<spki>"`) or completed (`change.new="active:<spki>"`) key rotation (§7.1) |
| `agent_upgraded` | info | | `agent.version` changed |
| `vuln_new` | per finding | ▲ `vuln.<id>` | a new finding; severity per §11 (KEV → `crit`, CVSS ≥ 7.0 → `warn`, else `info`) |
| `vuln_exploited` | crit | | an existing finding's CVE was added to CISA KEV |
| `vuln_fixed` | info | ▼ `vuln.<id>` | §11 |
| `vuln_mismatch` | info | | §11 |

### 12.3 Policy

Severities, thresholds, quotas, grants and output settings live in one
**TOML** policy file, loaded by the server at start and on `SIGHUP`. The
policy's data model is also published as a JSON Schema, and the file is
validated against it on load. TOML was chosen over the alternatives for
these reasons:

- unlike JSON, it allows comments, so each rule can say why it exists;
- unlike YAML, it has no implicit typing (`no` → false), and `*` in a glob
  is not special;
- it needs one mature library.

Every rule has an optional **selector** matched against **server-authoritative**
subject attributes (§4.6):

- `asset`: glob on `asset.id`;
- `group`: glob on `asset.group`;
- `kind`, `profile`: exact match;
- `source`: for `sync` thresholds.

For `[[severity]]`, the server walks rules in order and the **first
match** decides; if nothing matches, the catalogue default applies. For
`[[thresholds]]` and `[[quotas]]`, the server walks matching rules in
order and takes the **first match per field**, so a targeted rule can
override one parameter (such as `sync_max_age` or `os_eol_warn_days`)
without repeating unrelated defaults.

```toml
# Reboots of databases need a human to look.
[[severity]]
match    = { type = "reboot", group = "db/*" }
severity = "warn"

# Ephemeral containers come and go; that's not news.
[[severity]]
match    = { type = "asset_gone" }
severity = "suppress"

[[thresholds]]
match            = { profile = "system" }
os_eol_warn_days = 90

[[thresholds]]
match         = { profile = "service" }
tls_warn_days = 30

[[thresholds]]
match        = { asset = "svc:vulntools.net", source = "nvd" }
sync_max_age = "6h"

[[quotas]]
match                 = { profile = "system" }
max_interval          = "15m"
max_events_per_hour   = 50
allow_experimental_x  = false

[[grants]]
reporter = "linux:dmi:4c4c4544-0042-3510-8051-b4c04f4e3732"
subjects = ["svc:vulntools.net"]
role     = "primary"
```

### 12.4 Outputs

**Only the server sends events to external systems.** Collectors and
agents talk to the secmon server only. This means:

- reporters hold no credentials for external systems;
- routing and severity policy live in one place;
- events can carry context only the server has (fleet history, liveness,
  advisories).

**Per-subject event dampening.** To prevent a compromised or flapping
subject from flooding the event log, exhausting external ingest budgets,
or head-of-line-blocking the output cursor for healthy subjects, the
server MUST enforce a per-subject event quota (default 50 events/hour).
When a subject exceeds its quota, the server emits a single
`subject_throttled` (`warn`, firing condition) event and suppresses
further events from that subject until the window resets.

Every output carries the same CloudEvents (§12.1). They are delivered **at
least once**: each output keeps a cursor (the last delivered event `id`)
and retries until the receiver acknowledges. Receivers deduplicate by
`id`.

| Output | Protocol | Status |
|---|---|---|
| **Pull API** | `GET /v2/events?since=<id>`; response is CloudEvents batch JSON (`application/cloudevents-batch+json`) | required |
| **HTTP NDJSON push** | `POST` to a configured URL with configured headers (e.g. `Authorization: Bearer …`), body = one CloudEvent per line (`application/x-ndjson`). Optional Standard Webhooks signature headers. Optional extra copy of `time` under a configured field name, because log stores differ in which field they read as the timestamp. | first push output |
| **Syslog** | RFC 5424 over TLS (RFC 5425); MSG = the CloudEvent as JSON | later |
| **OTLP logs** | each event as an OpenTelemetry log record (`event.name` = type), over OTLP/HTTP | later |

### 12.5 Compatibility check

The interfaces above were chosen to work with common products without
writing anything vendor-specific. None of these products is required.

| Product | Events in | Canary verification | Alerting on secmon events |
|---|---|---|---|
| **Axiom** | HTTP NDJSON push to `POST /v1/ingest/<dataset>` with a bearer token; or OTLP; or Secure Syslog | query out (APL query API); or HTTP in from a monitor webhook | monitors (threshold, match, anomaly) with webhook, Slack, email, PagerDuty, Opsgenie, Teams, Discord |
| Splunk | syslog; HEC needs an adapter (different envelope) | query out (search API) | Splunk alerts |
| Elastic / OpenSearch | OTLP; syslog via Logstash | query out (search API) | Watcher / alerting |
| Grafana Loki | OTLP; syslog via Alloy | query out (LogQL) | Grafana alerting |
| Prometheus Alertmanager | adapter from `condition` to alerts | – | native: conditions become alerts |
| Generic webhook receiver | HTTP NDJSON push with Standard Webhooks signatures | HTTP in | – |

## 13. Storage and retention

- **State:** rows of `(subject, key, value, valid_from, valid_to, reporter,
  collector)`. `valid_to` is NULL for the current value; `reporter` and
  `collector` are the key's owner.
- **Volatile keys** (`log.canary.nonce`, `sync.*.last_attempt`,
  `sync.*.last_success`) keep only their latest value.
- **Lists** are stored once per hash, with per-reporter acknowledgements
  tracked in `(reporter, sha384)` (§6.3). To prevent disk exhaustion under
  400-day state retention, the server retains full list bodies only for
  each subject's current state plus a bounded ring of recent historical
  lists (default: last 10 unique lists or 32 MiB per subject); older list
  bodies are garbage-collected once unreferenced by any retained slot,
  while historical diffs remain preserved in events.
- **State-churn quotas:** the server bounds per-subject key counts (§5.2)
  and state-change rates so one compromised subject cannot exhaust storage
  or database write locks; excess churn triggers `subject_throttled`.
- **Findings & lifecycle cache:** active vulnerability findings live in
  normalized `findings` and `vuln_aliases` tables (§11) alongside cached
  advisory and OS lifecycle feeds (`sync.endoflife.*`, §9.6).
- **Retention:** state and events are kept for 400 days by default, so a
  full year can be compared. After that, subjects that are `gone` or long
  `silent` are archived, and their key pins (§7.1) are removed.
- **Backend:** SQLite is enough for a playground of up to a few thousand
  subjects. The data model has to map one-to-one onto Postgres.

## 14. Read API, exports and LLM interface

All endpoints in this section live on the **read & LLM plane** (§7.5) and
MUST NOT accept reporter mTLS credentials or expose write/admin mutations.
Responses MUST enforce any group-scope restriction attached to the
caller's read token and MUST NEVER expose `log.canary.nonce`.

### 14.1 Read API (OpenAPI 3.1)

The server publishes an **OpenAPI 3.1** description at
`GET /v2/openapi.json` covering all read endpoints:

| Endpoint | Returns |
|---|---|
| `GET /v2/summary` | fleet overview: subject counts by profile/kind/liveness, firing condition counts by severity, open vulnerability/KEV/CVE counts, and OS support status breakdown (`supported`, `eol_soon`, `eol`, `unknown`) |
| `GET /v2/conditions` | currently firing conditions across the fleet; filterable by `asset`, `group`, `severity`, `type` |
| `GET /v2/assets` | subjects with server-authoritative classification, `last_seen`, and current state (filterable by `group`, `kind`, `profile`, `liveness`, `os_support_status`, `has_kev`) |
| `GET /v2/assets/{id}` | one subject's metadata, current state (including `srv.os.eol_date`, `srv.os.support_status`, `srv.vuln.*`), active conditions, and optional state history (`?history=true&from=&to=`) |
| `GET /v2/events` | CloudEvents batch (`application/cloudevents-batch+json`, §12.1) with `?since=<id>&asset=&group=&type=&severity=&limit=` |
| `GET /v2/vulns` | active vulnerability findings and deduplicated CVE sets; filterable by `asset`, `group`, `cve`, `osv_id`, `purl`, `severity`, `kev=true`, `triage=open\|all`; supports `?group_by=asset\|cve` to answer both "which CVEs affect asset X?" and "which assets have CVE Y?" |
| `GET /v2/diff` | state or list diff between two timestamps for one subject (`?asset=&from=&to=`), or between two subjects (`?a=&b=`) |

Pagination uses opaque cursors with bounded page sizes (default 100, max
1,000). Subject IDs in path segments are URL percent-encoded (§4.1).

### 14.2 Exports and HTML UI

- **SBOM export:** `GET /v2/assets/{id}/sbom?format=cyclonedx|spdx`
  exports the subject's current `pkg.inventory` and `app.deps` as CycloneDX
  (JSON) or SPDX (JSON).
- **List retrieval:** `GET /v2/lists/{sha384}` returns a stored list body
  only if referenced by at least one subject within the caller's token
  scope.
- **Tabular exports:** fleet views (assets with OS EOL dates, active CVEs,
  firing conditions) MAY be requested as `text/csv`, with formula-injection
  neutralization applied to every cell (§15).
- **HTML UI:** server-rendered overview, asset detail, OS lifecycle, and
  vulnerability views. All HTML and export responses MUST send a strict
  `Content-Security-Policy` (no inline scripts) and
  `X-Content-Type-Options: nosniff`.

### 14.3 LLM tool interface (MCP)

The server exposes a read-only **Model Context Protocol (MCP)** interface
over stdio (local CLI) or streamable HTTP (`POST /v2/mcp`, authenticated
with a read-only token, §7.5). MCP tools call the exact same read-only
service layer and obey the same group-scope filters as §14.1:

| Tool | Purpose |
|---|---|
| `fleet_summary` | fleet health, firing condition counts, OS EOL and CVE totals |
| `list_conditions` | currently firing conditions, filterable by group/severity/type |
| `get_asset` | current state, OS support end date, recent events for one subject |
| `list_events` | paginated event history with filters |
| `query_vulns` | deduplicated CVEs and findings for one asset, or affected assets for a CVE/KEV |
| `list_os_eol` | subjects sorted by `srv.os.eol_date`, filterable by `support_status` |
| `diff_state` | state or package diff over time or between two subjects |

Tool outputs are bounded in size (truncated with explicit pagination
cursors) so a single call cannot overflow an LLM context window.

### 14.4 Untrusted data and prompt-injection defences

Every reporter-controlled value (hostnames, `os.description`, package
names, HTTP headers, `collector.error`, event `detail`) is attacker-controlled
input and may contain prompt-injection instructions aimed at an LLM
consumer:

- **Structured separation:** API and MCP responses MUST return untrusted
  fields strictly as JSON string properties inside a typed schema—never
  concatenated into instruction-like prose. MCP tool descriptions and
  response envelopes MUST mark reporter-derived fields as untrusted data.
- **Sanitisation and bounds:** control characters (other than standard
  whitespace where permitted) are escaped or stripped; field lengths are
  capped (§5.2, §6.3, §12.1).
- **Capability boundary:** because MCP credentials are strictly read-only
  (§7.5), a hijacked LLM session CANNOT mint enrolment tokens, revoke pins,
  reclassify assets, edit policy, or silence alerts.

## 15. Security considerations

**Core requirement: monitored devices MUST NOT be able to compromise the
monitoring system.** A compromised host, container, or service—even one
holding valid reporter credentials—MUST NOT be able to take over the
server, read or corrupt other subjects' data, disable its own monitoring
signals, or degrade availability or alerting for the rest of the fleet.

- **Availability & blast-radius containment:**
  - hard caps on snapshot body (16 MiB), collectors (32), keys (500 per
    collector, 2,000 per subject), lists (25,000 elements / 4 MiB), `purl`
    (512 B), `collector.error` (512 B), and event `detail` (1 KiB) (§5.2,
    §6.3, §12.1); `x.*` keys disabled by default (§8);
  - per-reporter rate limits and concurrency cap (max 1 in-flight snapshot
    per reporter), enforced before decoding full bodies or taking DB write
    locks (§6.5);
  - per-subject event rate limiting (`subject_throttled`) so one flapping
    or hostile subject cannot flood the event log or stall downstream
    output cursors (§12.4);
  - bounded per-subject historical list storage (§13), async vulnerability
    matching in a bounded worker pool (§11), capped active subjects and
    rate limits on reusable group tokens (§7.3), and an in-memory ring
    buffer for unauthenticated syslog input (§10).
- **Signal integrity (anti-evasion):**
  - classification (`kind`, `profile`, `lifecycle`, `group`) and
    `agent.interval` bounds are server-authoritative (§4.6, §9.1);
  - `srv.canary` requires a received canary issued within `canary_max_age`
    and is evaluated even if `log.canary.*` is omitted (§10);
  - omitted collectors raise `collector_removed`, absent required keys
    raise `required_key_missing`, and missing inventories never clear open
    vulnerability findings (§6.5, §11);
  - past-oriented timestamps in the future are rejected (`value_invalid`,
    §5.5), and `seq` tracks `MAX(max_seq, seq)` (§6.4).
- **Confidentiality & plane separation:**
  - reporter ingress (write-only mTLS) is strictly separated from the
    read/operator plane; reporter credentials MUST NEVER access
    `/v2/assets`, `/v2/events`, UI, exports, or admin operations (§7.5);
  - list deduplication (`409 missing_lists`) is scoped per reporter to
    prevent cross-subject existence oracles (§6.3);
  - mTLS ingress terminates directly in `secmon-server` (or via L4
    passthrough), never via L7 header forwarding (§7.4);
  - log-store canary adapters use static timestamp-only query templates and
    never interpolate reporter-controlled strings (§10);
  - the agent's private key and `seq` live outside `SECMON_STATE_DIR` so
    collectors cannot read or tamper with them (§5.1, §7.1).
- **Every value is attacker-influenced.** Package names, `/etc/os-release`
  in an image, hostnames, pod names, status files and HTTP headers can all
  be chosen by whoever controls the subject or its inputs. Therefore:
  - framing is strict and fails closed (§5.2, §5.3);
  - values are never put into shell commands, SQL text, file paths or
    regular expressions; parameters only;
  - every output escapes values for its own context: HTML in reports,
    JSON in the API; HTML UI and export endpoints set a strict
    `Content-Security-Policy` and `X-Content-Type-Options: nosniff`;
  - CSV exports prefix cells starting with `=`, `+`, `-`, `@`, TAB or CR
    with `'`, to prevent formula injection;
  - logs written by the server escape control characters.
- **A compromised subject can lie** about any key. secmon's defences are
  signals that are hard to fake together: liveness, canaries delivered
  through a pipeline the subject doesn't control, sync freshness, sequence
  numbers, identity hints and independent observers. Self-reported state
  is evidence, not proof.
- **No home-grown crypto** (§7). Only standard-library TLS, signatures and
  hashes, plus external CAs where issuing is needed.
- **Spoofing:** the reporter ID comes from its pinned key or certificate.
  Reporting on any subject other than itself needs a grant (§6.2).
- **Replay** of an old snapshot shows up as `seq_regressed`. The server
  MUST reject snapshots whose `collected_at` differs from its own clock by
  more than `max_clock_skew` (default 5 min).
- **Reserved keys:** `srv.*` and `ext.*` can't be set by reporters.
- **Least privilege & collector isolation:** the agent SHOULD run
  unprivileged. Values that need root (DMI UUID on Linux) are pinned at
  install time (§4.5) rather than read with elevated rights on every run.
  On Linux (kernel ≥ 5.13), the agent isolates collector child processes
  from its private key and `seq` directory using **Landlock** (rootless),
  with a separate unprivileged `secmon-collector` UID as fallback on older
  kernels, FreeBSD, and illumos.
- **No secrets** in collector output or status files (§5.1, §8.3). The
  server's stored state is reconnaissance data about the fleet and must be
  protected as such.
- **Output credentials** (log store tokens, webhook secrets) live only in
  the server's configuration, never with reporters.

## 16. Glossary of standards

| Name | Reference |
|---|---|
| JSON Lines | jsonlines.org (also known as NDJSON) |
| I-JSON | RFC 7493 |
| JCS | RFC 8785, JSON Canonicalization Scheme |
| ABNF | RFC 5234 |
| ISO 8601 / RFC 3339 | date/time formats (`YYYY-MM-DD`, UTC timestamps) |
| OpenTelemetry semantic conventions | opentelemetry.io/docs/specs/semconv |
| Package URL | github.com/package-url/purl-spec |
| OSV | ossf.github.io/osv-schema |
| CycloneDX / SPDX | cyclonedx.org (1.5+), spdx.dev (2.3+) |
| OpenVEX | github.com/openvex/spec |
| CloudEvents 1.0 | cloudevents.io (CNCF) |
| Standard Webhooks | standardwebhooks.com |
| Syslog | RFC 5424 (format), RFC 5425 (TLS), RFC 5426 (UDP), RFC 6587 (TCP framing) |
| Tag URI | RFC 4151 |
| CISA KEV | cisa.gov/known-exploited-vulnerabilities-catalog |
| CVSS | first.org/cvss, v3.1 and v4.0 |
| TOML | toml.io, v1.0.0 |
| JSON Schema | json-schema.org, 2020-12 |
| OpenAPI 3.1 | spec.openapis.org/oas/v3.1.0 |
| Model Context Protocol (MCP) | modelcontextprotocol.io |

## 17. Decision log

| # | Date | Decision |
|---|---|---|
| D1 | 2026-10-17 | Push full snapshots; the server derives state changes and events. Logging pipelines are out of scope, except for the canary. |
| D2 | 2026-10-17 | Collect `boot.time` alongside `boot.id`. |
| D3 | 2026-10-18 | Subjects include non-host services (e.g. `vulntools.net`, `vivantrural.com`). Reporter and subject are separate concepts (§6.2). |
| D4 | 2026-10-18 | The collector output format is strict and fails closed (§5). |
| D5 | 2026-10-18 | On Linux, the DMI UUID takes precedence over `machine-id` (§4.2), with identity pinning (§4.5). |
| D6 | 2026-10-18 | ~~The server runs a built-in CA~~ superseded by D12. |
| D7 | 2026-10-18 | Containers: an agent per container (the VM model) first; host agents reporting on guests later. |
| D8 | 2026-10-18 | Agentless collection over SSH is a future enhancement. |
| D9 | 2026-10-18 | Only the server talks to external systems (§12.4). |
| D10 | 2026-10-18 | Severities and thresholds are configurable per selector (§12.3). |
| D11 | 2026-10-18 | Prefer existing standards: JSON Lines with an emit helper for collector output; I-JSON + JCS on the wire; purl inventories; OSV findings; OTel key names where meanings match. Replaces the custom grammar of draft 2. |
| D12 | 2026-10-18 | No built-in CA, no hand-written crypto. Pinned client keys by default; an external CA (step-ca, Vault, SPIFFE) as the alternative (§7). |
| D13 | 2026-10-18 | Events use CloudEvents 1.0. Outputs: pull API, then HTTP NDJSON push; syslog and OTLP later. Conditions are marked firing/resolved (§12). |
| D14 | 2026-10-18 | The policy file is TOML, validated against a JSON Schema (§12.3). |
| D15 | 2026-10-18 | Inside view = `primary`, outside view = `observer`. A service on several systems is split into instance subjects grouped by service (§6.2). |
| D16 | 2026-10-18 | Ephemeral containers enrol with scoped group tokens. Kubernetes service-account tokens are added if Kubernetes is used; SPIRE is optional (§7.3). |
| D17 | 2026-10-18 | Hosts collect host state *and* the state of the services they run, including upstream sync status (`sync.*`) and derived freshness (§8.3, §9.4). Services hand over state through a status file read by a host collector (refined by D19). |
| D18 | 2026-10-18 | Axiom is used as a compatibility check for the interfaces, not as a requirement (§12.5). |
| D19 | 2026-10-22 | Service state is read from the service's own API where one exists (vulntools.net: sync status in PostgreSQL, exposed through its API), otherwise from a status file; never directly from the database. New services expose state in the §5.2 record format (§8.3). |
| D20 | 2026-10-22 | Vulnerability severity: CISA KEV first (`crit`), then CVSS (≥ 7.0 → `warn`). KEV additions to existing findings raise `vuln_exploited` (§11). |
| D21 | 2026-10-22 | Namespace `com.uraeus`: event types `com.uraeus.secmon.*`; certificate IDs as tag URIs under `uraeus.com` (§7.2, §12.1). |
| D22 | 2026-12-21 | Explicit security invariant: monitored devices MUST NOT be able to compromise, silence, or degrade the monitoring system (§3, §15). |
| D23 | 2026-12-21 | Classification (`kind`, `profile`, `lifecycle`, `group`) and `agent.interval` bounds are server-authoritative; canary freshness (`canary_max_age`), `collector_removed`, `required_key_missing`, future-timestamp rejection, and `MAX(max_seq, seq)` close signal-evasion gaps (§4.6, §5.5, §6.4, §6.5, §9.1, §10, §11). |
| D24 | 2026-12-21 | Blast-radius containment: tighter snapshot/list/key/error caps, `x.*` off by default, per-reporter ingress rate & concurrency limits, per-subject event dampening (`subject_throttled`), bounded historical list retention, async vuln matching, in-memory syslog buffer, and `max_active_subjects` caps on reusable group tokens (§5.2, §6.5, §7.3, §10, §11, §12.4, §13). |
| D25 | 2026-12-21 | Plane & credential isolation: separate write-only reporter ingress from read/operator plane, terminate mTLS directly in `secmon-server`, scope `409` list dedup per reporter, isolate agent private keys/`seq` outside `SECMON_STATE_DIR`, add enrolment/rotation audit events, and require static timestamp-only query templates in log-store adapters (§5.1, §6.3, §7.1, §7.4, §7.5, §10, §12.2). |
| D26 | 2026-12-27 | Base OS support lifecycle tracking: server syncs an OS lifecycle feed (`sync.endoflife.*`), resolves `srv.os.eol_date` and `srv.os.support_status` using `(os.id, os.version, asset.support_tier)` with optional `/etc/os-release` `SUPPORT_END` fallback, and raises `os_eol_soon` / `os_eol` / `os_supported` condition events (§4.6, §8.1, §9.6, §12.2). |
| D27 | 2026-12-27 | Vulnerability findings are stored in normalized `findings` and `vuln_aliases` tables alongside `srv.vuln.*` summary keys so per-asset CVE sets and fleet-wide CVE queries are fast and exact; optional OpenVEX-aligned server triage keeps raw matches auditable (§11, §13, §14.1). |
| D28 | 2026-12-27 | Read API (OpenAPI 3.1), CycloneDX/SPDX SBOM exports, and read-only MCP interface specified in §14 with strict structured separation and read-only capability boundaries for prompt-injection defence (§7.5, §14). |
| D29 | 2026-12-28 | Service collectors: `vulntools.net` uses a dedicated read-only API token (`0600`); `vivantrural.com` will adopt §5.2 JSONL when it gains dynamic state (static site initially, monitored via version/deploy/TLS/HTTP/DNS) (§8.3). |
| D30 | 2026-12-28 | OS lifecycle feed defaults to `endoflife.date` JSON API (with local TOML overrides) and `os_eol_warn_days = 90` (§9.6). |
| D31 | 2026-12-28 | Agent isolates collector processes from its private key and `seq` directory via Linux Landlock (kernel ≥ 5.13) with optional separate `secmon-collector` UID fallback (§5.1, §7.1, §15). |
| D32 | 2026-12-28 | Server plane layout: `-ingress-listen :8443` (direct mTLS write-only), `-read-listen 127.0.0.1:8080` (read/UI/MCP), and Admin plane via local CLI over a `0600` Unix domain socket (`secmon-server admin …`) (§7.4, §7.5). |
| D33 | 2026-12-28 | Initial fleet & vulnerability matching priority: Debian (`dpkg`/OSV), Node (`npm`/OSV), Go (`golang`/OSV), FreeBSD (`pkg`/VuXML), and SmartOS (`pkgsrc`/`pkg-vulnerabilities`) (§1.2, §11). |
| D34 | 2026-12-28 | Canary return path confirmed: query-out (Axiom adapter first) as primary, syslog-in (ring-buffered) as default without a queryable store, and local check as diagnostic (§10). |
| D35 | 2026-12-31 | Post-quantum transport & key transition (per Dec 30, 2026 USG/NSA/CISA/NIST joint statement): reporter mTLS ingress & agent require TLS 1.3 with hybrid ML-KEM key exchange (`SecP384r1MLKEM1024`, no classical-only or 128-bit curve downgrade) and generate ECDSA P-384 client keys (2-year lifetime, `secmon-agent rotate` + `rotate_every` auto-rotation); server `-reject-weak-keys` (default `true`) rejects Ed25519/P-256/RSA<3072 on new enrolments, Mode 2, and rotation promotion while allowing already-pinned legacy keys to rotate upward via `POST /v2/rotate` (§7.1, §7.4). |
| D36 | 2027-01-02 | Full CNSA 2.0 hash alignment: migrated SPKI pins, enrolment/read token hashes, JCS list digests (`*.sha384`), `tls.cert.sha384`, `GET /v2/lists/{sha384}`, derived `boot.id` hashes, and release `SHA384SUMS` to SHA-384 (96 lowercase hex). External Standard Webhooks push signing remains HMAC-SHA256 per the Standard Webhooks specification (§6.3, §7.1, §12.4, §14.2). |

## 18. Implementation status

The code in this repository implements protocol v1. Its differences from
this spec, roughly in the order they should be fixed:

| # | Area | v1 (implemented) | v2 (this spec) |
|---|---|---|---|
| 1 | Collector output | JSON Lines + `$SECMON_EMIT` + fail-closed parser + Linux & svc collectors implemented (`M0`–`M1`) | JSON Lines + emit helper; fail closed (§5) |
| 2 | Collector failure | Agent fail-closed discard (`M1`) + server carry-forward & `collector_removed` (`M3`) implemented | carried forward (§5.3, §6.5) |
| 3 | Identity | DMI-first + pinning + container hint separation implemented for Linux (`M1`), FreeBSD, and illumos/SmartOS (`M8`) | §4.2, §4.5 |
| 4 | Key names | OTel + v2 keys implemented in agent/collectors (`M0`–`M1`); `log.dev_log` dropped | OTel names where meanings match; `log.dev_log` dropped (§8) |
| 5 | Inventory | Sorted purl lists implemented for dpkg/rpm/apk + Go/npm/Composer lockfiles (`M1`) | purl list (§8.2) |
| 6 | Auth & planes | TLS 1.3 hybrid PQC (`SecP384r1MLKEM1024`) mTLS with pinned ECDSA P-384 keys (Mode 1), Mode 2 CA URI SAN/SPIFFE, enrolment/rotation tokens, 3-plane separation & `0600` Unix socket admin implemented (`M2`, `D35`) | pinned keys + enrolment tokens; separate write/read/admin planes (§7) |
| 7 | Reporter/subject | TOML policy + JSON Schema + `SIGHUP` reload + grants & observer `ext.<alias>.` prefixing implemented (`M2`–`M3`) | grants, primary/observer (§6.2) |
| 8 | Body | `/v2/snapshot` atomic ingest, per-reporter `409` list dedup, rate/concurrency gate (`429`), anti-evasion locks implemented (`M3`) | `kv` per collector with status; JCS-hashed lists; `/v2/snapshot` |
| 9 | Events | CloudEvents 1.0 envelope, firing/resolved conditions, TOML severity policy, `subject_throttled` dampening (`M3`) & HTTP NDJSON push with Standard Webhooks HMAC signing (`M7`) implemented | CloudEvents with conditions; TOML policy; HTTP NDJSON push (§12) |
| 10 | Canary | Hardened UDP/TCP (RFC 6587)/TLS (RFC 5425) syslog with bounded in-memory ring buffer, Axiom APL query-out adapter, `POST /v2/canary`, and `canary_max_age` sweep implemented (`M4`) | + TCP/TLS syslog (ring buffer), query-out adapters, `canary_max_age` (§10) |
| 11 | Derived state & feeds | Liveness, TLS expiry, sync freshness, log canary, Base OS EOL (`endoflife.date`), and async CVE/OSV/VuXML/pkgsrc/KEV matching + OpenVEX triage implemented (`M3`–`M6`) | + TLS expiry, sync freshness, OS EOL lifecycle, normalized CVE/OSV matching (§9.3–§9.6, §11) |
| 12 | Read API, exports, retention | OpenAPI 3.1 Read API, CycloneDX/SPDX SBOM & formula-safe CSV exports, hardened HTML UI, read-only stdio/HTTP MCP server (`M7`), and list-ring + 400-day retention GC (`M8`) implemented | OpenAPI 3.1 Read API, `/v2/vulns`, SBOM export, MCP, list/event retention GC (§13, §14) |

## 19. Open questions & future cryptographic work

No protocol v2 open questions remain (all draft 7 questions resolved in D29–D35).

### Future post-quantum cryptography (PQC) work

Following the December 30, 2026 USG/NSA/CISA/NIST joint statement (D35),
confidentiality in transit is already protected against Harvest-Now-Decrypt-Later
via TLS 1.3 + `SecP384r1MLKEM1024` hybrid key exchange, and new agent keys
use ECDSA P-384. Planned follow-up items once upstream stdlib/ecosystem support matures:

1. **ML-DSA (FIPS 204) mTLS certificates:** Go 1.26 does not yet include
   `crypto/mldsa` or native ML-DSA X.509/TLS certificate support in the standard
   library. Once Go's `crypto/x509` and `crypto/tls` add native ML-DSA-87 / ML-DSA-65
   support, switch `cmd/secmon-agent/identity.go` to generate ML-DSA keys and
   roll existing fleets zero-downtime via `POST /v2/rotate` (no wire-protocol
   change required because pins are `SHA-384(SPKI)`).
2. **Fleet cryptographic posture auditing:** extend service/TLS collectors (§8.3)
   to emit `tls.cert.key_type`, `tls.cert.sig_alg`, and negotiated `tls.kex` so
   `secmon` can inventory and alert on deprecated classical algorithms (DSA,
   P-256, Ed25519, RSA-2048, non-PQC key exchange) across monitored services.
3. **Hardened TLS 1.3-only syslog option:** add a `-syslog-tls-min13` flag once
   deployed syslog forwarders (`rsyslog`, `syslog-ng`, `vector`) uniformly
   support TLS 1.3 + ML-KEM.
