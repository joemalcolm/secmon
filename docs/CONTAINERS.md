# Phase 2 Container Deployment Guide

This guide covers running `secmon-agent` inside containers (Docker, Podman, or Kubernetes) following `SPEC.md` §4.2, §4.6, §7.3, and §14.2.

## Identity & Lifecycle Model

Containers follow the same self-reporting model as VMs, with two key differences:

1. **Daemon interval mode:** Containers typically do not run `cron` or systemd timers. Run `secmon-agent` with `-interval 5m` (or configure `interval = "5m"` in `agent.toml`) so it loops inside the container or sidecar.
2. **Container-safe identity (§4.2):** `collectors/linux/00-identity` detects container runtimes (`/.dockerenv`, `/run/.containerenv`, cgroup, Kubernetes) and **never** uses the host's DMI UUID or the image's `/etc/machine-id` as `asset.id`. Those are reported separately as `id.host_dmi_uuid` and `id.image_machine_id`.
   - **Ephemeral workloads:** omit `SECMON_ASSET_ID` so the collector resolves `container:<runtime>:<id>` or `k8s:<namespace>/<pod>`.
   - **Long-lived stateful containers:** set `SECMON_ASSET_ID=ctr:<workload>/<instance>` and mount a persistent volume at `/var/lib/secmon`.

## Minting a Bounded Reusable Enrolment Token (§7.3)

On the secmon server host (via the local `0600` admin Unix socket), mint a reusable token scoped strictly to the container group, with `lifecycle=ephemeral` and a hard `max-active` cap:

```sh
secmon-server admin enrol-token \
  -scope 'container:*' \
  -kind container \
  -profile system \
  -lifecycle ephemeral \
  -group app/web \
  -max-uses 100 \
  -max-active 20 \
  -ttl 86400
```

Because `kind`, `profile`, `lifecycle`, and `group` are locked by the server at enrolment (§4.6), a compromised container cannot downgrade its own group or silence alerting. When an ephemeral container terminates, liveness transitions to `gone` (`asset_gone`) and its SPKI pin is automatically removed during retention GC (§13).

## Minimal `agent.toml` for Containers

```toml
server_url   = "https://secmon.internal:8443"
server_ca    = "/etc/secmon/server-ca.pem"
private_dir  = "/var/lib/secmon/private"
state_dir    = "/var/lib/secmon/state"
interval     = "5m"
sandbox      = "landlock"

[[subjects]]
name           = "self"
collectors_dir = "/usr/local/lib/secmon/collectors/linux"
```

Pass the enrolment token at startup via a mounted secret file (`-enrol-token-file /run/secrets/secmon_enrol_token`, unlinked or unused once `private_dir/cert.pem` is enrolled).

## Group-Scoped Read & MCP Tokens (§14.2)

To allow a team or LLM assistant to inspect **only** `app/*` containers without accessing database or infrastructure hosts:

```sh
secmon-server admin read-token \
  -name app-team-readonly \
  -group 'app/*'
```

This token works on both the Read API (`GET /v2/assets`, `GET /v2/vulns`, `GET /v2/assets/{id}/sbom`) and the read-only MCP endpoint (`POST /v2/mcp`), returning `404`/empty results for subjects outside `app/*`.
