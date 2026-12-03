# Sandbox capability manifests

Daythread tools that run isolated declare a **sandbox profile**: the filesystem,
network, environment and resource surface they are allowed to use. The profile is
the declaration; the platform backend enforces it (Landlock/seccomp on Linux,
seatbelt on macOS, Job Objects on Windows, bwrap as a configured fallback).

Status: **schema and validation only** (slice `64a` of `#64`). Nothing in this
slice changes how a step runs; the backends consume the profile in `64b`-`64e`.

## Shape

```json
{
  "fs_read": ["/usr/share/zoneinfo", "$HOME/notes"],
  "fs_write": ["$HOME/out", "$TMP"],
  "network_hosts": ["api.example.com", "*.internal.example.com"],
  "env_allow": ["DAYTHREAD_TOKEN", "LANG"],
  "max_memory_mb": 512,
  "max_cpu_seconds": 30,
  "max_processes": 8
}
```

Every field is optional; a missing field keeps the deny-by-default value.

| field | default | meaning |
|---|---|---|
| `fs_read` | `[]` | extra read paths; the backend still grants its own runtime base (interpreter, stdlib) |
| `fs_write` | `["$HOME", "$TMP"]` | writable paths only; empty list means no writes |
| `network_hosts` | `[]` | **empty means no egress**, not "any host" |
| `env_allow` | `[]` | host environment names a step may read; secrets are injected only through this list |
| `max_memory_mb` | `null` | backend default when null |
| `max_cpu_seconds` | `null` | backend default when null |
| `max_processes` | `null` | backend default when null |

`$HOME` and `$TMP` are the only path tokens; absolute paths are allowed as-is.
Relative paths, `~`, `..` and NUL are refused. Host entries must be lowercase
hostnames or `*.suffix` wildcards; `*` alone, schemes, ports and paths are refused
because they hide what is actually reached.

## Contract

1. **Declared is enforced.** The effective profile is derived from the manifest
   only; a tool cannot widen it at runtime.
2. **Default deny.** No declaration means no network and writes only to
   `$HOME`/`$TMP`.
3. **Fail closed, never downgrade.** A backend that cannot enforce a declared
   capability marks the tool `unsupported` and refuses the isolated run; setup
   failure fails the step instead of running unsandboxed.
4. **The ledger records what ran.** The step payload carries the effective
   backend, profile hash and capabilities, not the manifest's wishes.
5. **Refused by name.** Unknown fields, malformed hosts, escaping paths and
   non-positive limits raise `validation_error` naming the field; the tool
   registry refuses to import with an invalid profile.

## Platform support

| platform | backend | status |
|---|---|---|
| Linux | Landlock + seccomp; bwrap fallback when configured | `64b` |
| macOS | generated seatbelt profile (`sandbox-exec`) | `64c` |
| Windows | Job Object limits, AppContainer/restricted token where available | `64d` |
| Docker | read-only mounts + network policy; never `--privileged`, never the Docker socket | `64e` |

A capability the platform cannot enforce is reported as `unsupported`, not
silently dropped. This document is updated with the per-platform matrix when
`64e`/`64f` land.

## Supported dimensions per backend

| backend | platform | fs read/write | network | hosts allowlist | seccomp | status |
|---|---|---|---|---|---|---|
| `landlock` | Linux ≥ 5.13 (ABI 1+) | **enforced** | **ports only** (ABI 4+, default deny) | **unsupported** — a manifest that declares hosts refuses the run | **enforced** (deny list, `SIGSYS`) | this slice (`64b`) |
| `bwrap` | Linux | enforced by bind mounts | namespace-level | unsupported (falls back to whole-network toggles) | not applied | existing fallback, kept behind the backend setting |
| `docker` | Linux | read-only mounts | network policy | per-container policy | host-level | slice `64e` |
| `sandbox-exec` | macOS | enforced by seatbelt profile | per-host rules | per-host rules | not applied | slice `64c` |
| Job Object | Windows | n/a | n/a | n/a | n/a | slice `64d` |

The Linux `landlock` row is deliberately narrow: Landlock network rules can
restrict `connect()` by **port**, not by destination address. Enforcing a host
allowlist therefore needs a network namespace plus a firewall, which requires
privilege the core does not take. Per D3, declaring `network_hosts` on this
backend is an *unsupported capability* and the spawn is refused, rather than
silently downgrading to a port filter.

## Checking a host

```console
$ dt config set sandbox.backend landlock
$ dt doctor
...
sandbox:     landlock
sandbox_linux: abi=v7 backend=landlock fs=enforced hosts=unsupported (spawn refused) network=ports-only seccomp=enforced (deny list)
```

`dt doctor` reports what this kernel actually enforces; `unsupported` means a
manifest that declares that dimension will be refused at spawn time.

## What is recorded

`run_confined()` returns the effective profile (backend, ABI, resolved read and
write paths, allowed ports, whether seccomp was installed) and `setup_ms`
measured inside the child. Slice `64e` writes that profile into the step
payload so the ledger records what actually ran, not what the manifest wished.
