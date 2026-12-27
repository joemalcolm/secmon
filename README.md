# secmon

A playground for security monitoring through asset **state**: agents push
full key-value snapshots, and the server keeps them as change points and
turns changes into events. Logging pipelines are out of scope, except that
secmon checks they deliver (see *log canary*).

```
collectors (sh) ──key=value──▶ secmon-agent ──JSON snapshot──▶ secmon-server
                                    │                          ├─ state  (asset, key, value, valid_from, valid_to)
          logger ── syslog ─ ─ ─ ─ ─│─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ▶├─ events (derived from state changes)
                                                               └─ report  http://127.0.0.1:8080/
```

See [docs/SPEC.md](docs/SPEC.md) for the full specification (protocol v2); this
README describes what is implemented today (v1).

## Run it

```sh
go build -o bin/ ./cmd/...
SECMON_TOKEN=secret ./bin/secmon-server -db secmon.db
SECMON_TOKEN=secret ./bin/secmon-agent -state-dir ./state -interval 5m   # or -dry-run
```

The agent runs every executable in `collectors/<goos>/` in lexical order.
With `-interval 0` (the default) it runs once, for cron. The server then
expects a snapshot every `-default-interval`.

## Collector line format

```
key=value
key<<DELIM            # multi-line blob, e.g. a package inventory
...
DELIM
```

Keys match `[a-z0-9][a-z0-9_.-]*`. A blob is stored once by hash; the
snapshot carries `key.sha256` and `key.lines`. If two collectors emit the
same key, the later one wins. `srv.*` is reserved for state the server
derives.

## Asset identity

Every asset has an `asset.id` that is unique and textual:
`<scheme>:<namespace>:<value>`. The first matching rule wins:

| # | situation | asset.id |
|---|---|---|
| 1 | operator sets `$SECMON_ASSET_ID` | used verbatim, e.g. `ctr:web/frontend-0` |
| 2 | container, container ID discoverable | `container:<runtime>:<64-hex id>` |
| 3 | Kubernetes pod, no container ID | `k8s:<namespace>/<pod>` |
| 4 | container, nothing else | `container:<runtime>:uuid:<persisted>` |
| 5 | host/VM with `/etc/machine-id` | `linux:machine-id:<id>` |
| 6 | host/VM with readable DMI UUID | `linux:dmi:<uuid>` |
| 7 | fallback | `linux:uuid:<persisted in state dir>` |

Every hint is also reported (`id.machine_id`, `id.dmi_uuid`,
`id.container_id`, `id.k8s_*`), so identities can be correlated later. A
change in any of them raises `identity_drift`.

Containers don't need their host to be visible. Each reports its own
`asset.kind=container`, and these optional settings let you describe them:

- `SECMON_LIFECYCLE=long|ephemeral`: defaults to `ephemeral` for
  containers, `long` otherwise. A silent `long` asset is `asset_silent`
  (warn); a silent `ephemeral` one is `asset_gone` (info).
- `SECMON_ASSET_GROUP`: the workload, e.g. `web/frontend`, used to
  aggregate short-lived instances.
- `SECMON_IMAGE`: the image reference or digest.
- `SECMON_PARENT_ID`: the host's asset ID, when known.

A container shares its host's kernel. When its `boot.id` changes, that is
reported as `host_reboot`, which may be the only sign of the host you get.

Two assets claiming the same ID (cloned images, copied state dirs) show up
as `seq_regressed` or `boot_time_regressed`.

## Core keys (Linux today)

| collector | keys |
|---|---|
| 00-identity | `asset.{id,id_source,kind,lifecycle,group,parent,hostname}`, `id.*`, `virt.type`, `container.{runtime,image}` |
| 10-boot | `boot.id`, `boot.time` (unix seconds), `proc1.started` |
| 20-os | `os.{id,version_id,codename,pretty_name}`, `kernel.{name,release,version}`, `arch` |
| 30-packages | `pkg.manager`, `pkg.inventory` (blob: name, version, arch, source, source version), `pkg.reboot_required` |
| 40-logging | `log.{syslog,auditd,forwarder,dev_log}`, `log.canary.{nonce,submitted}` |
| (agent) | `agent.{version,goos,interval}`, `agent.collector.<name>=ok\|error` |
| (server) | `srv.liveness=alive\|silent\|gone`, `srv.canary=ok\|missing` |

## Log canary

On each run, `40-logging` logs `secmon-canary nonce=<32 hex>` through
`logger`. The server expects that nonce to come back through the logging
pipeline within `-canary-grace`. It can arrive two ways:

- **syslog**: forward to the server's UDP listener (`-syslog`, default
  `127.0.0.1:5514`).
- **HTTP**: have your log store call `POST /v1/canary {"nonce": "..."}`.

If it doesn't arrive, the server raises `canary_missing`. Note that
`log.canary.submitted=yes` only means `logger` exited 0, which it also does
when nothing is listening on `/dev/log`.

## Events

`asset_new`, `asset_silent`, `asset_gone`, `asset_returned`, `reboot`,
`host_reboot`, `boot_time_regressed`, `container_restarted`,
`kernel_changed`, `os_upgraded`, `os_changed`, `packages_changed` (with a
diff), `reboot_required`, `logging_changed`, `canary_missing`,
`canary_recovered`, `identity_drift`, `seq_regressed`, `collector_failed`,
`collector_recovered`, `agent_upgraded`.

Rules live in `cmd/secmon-server/rules.go`, keyed by state key. A change
with no rule is still in the history; it just doesn't raise an event.

## HTTP API

- `POST /v1/snapshot`: agent push (bearer token)
- `POST /v1/canary`: canary receipt from a log store (bearer token)
- `GET /v1/assets`: assets with their current state
- `GET /v1/events?since=<id>[&asset=<id>]`: tail events
- `GET /`, `GET /asset?id=…`, `GET /blob/<sha256>`: HTML report

## Next steps

1. **CVEs**: match `pkg.inventory` against OSV (Debian/Ubuntu by source
   package), VuXML for FreeBSD and pkgsrc-vulnerabilities for SmartOS. Write
   the result as derived `srv.cve.*` state so new and fixed CVEs become
   events.
2. **Container images**: SBOM per image digest rather than per container.
3. **FreeBSD** collectors: `kern.hostuuid`, `sysctl kern.boottime`,
   `freebsd-version -ku`, `pkg query`, `pkg audit`, `jls` for jails.
4. **illumos/SmartOS** collectors: `hostid` + `zonename`/zone UUID,
   `kstat -p unix:0:system_misc:boot_time`, `uname -v`, `pkg_info`,
   `pkg_admin audit`, `vmadm list` / `zoneadm list` from the global zone.
5. Transport: mTLS and per-asset credentials; send each blob only when its
   hash is new to the server.
