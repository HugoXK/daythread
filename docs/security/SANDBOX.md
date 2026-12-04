# Sandbox capability manifests

Daythread tools that run isolated declare a **sandbox profile**: the filesystem,
network, environment and resource surface they are allowed to use. The profile is
the declaration; the platform backend enforces it (Landlock/seccomp on Linux,
seatbelt on macOS, Job Objects on Windows, bwrap as a configured fallback).

Status: **the run path consumes the profile** (slices `64a`-`64e` of `#64`).
`dt config set sandbox.backend <none|sandbox-exec|docker|bwrap|landlock>` selects
the backend; the generators and the precedence rule below are enforced before a
child exists, and a declaration the backend cannot express refuses the run.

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
| `fs_read` | `[]` | extra read paths; nothing is granted implicitly — a caller that needs an interpreter or stdlib passes that path itself |
| `fs_write` | `["$HOME", "$TMP"]` | writable paths only; empty list means no writes |
| `network_hosts` | `null` | tri-state: **absent/`null` is undeclared** (the tool's legacy `network` flag decides, as it always did); `[]` is a declared **no egress**; a list is a declared allowlist — never "any host" |
| `env_allow` | `[]` | host environment names a step may read; secrets are injected only through this list, and a caller must pass it to `run_confined(env=...)` — the backend never filters the inherited environment by itself |
| `max_memory_mb` | `null` | backend default when null |
| `max_cpu_seconds` | `null` | backend default when null |
| `max_processes` | `null` | backend default when null |

`$HOME` and `$TMP` are the only path tokens, and a declared path must stay
under one of them (an absolute path is accepted only inside them). `$TMP` is the
step's own directory: the runtime creates `$HOME/tmp/steps/<step>` per isolated
step and hands it to the plan, so `TMPDIR` is never read and cannot become a
second grant root. Everything outside `$HOME`/`$TMP` is refused before the spawn.
Relative paths, `~`, `..` and NUL are refused. Host entries must be lowercase
hostnames or `*.suffix` wildcards; `*` alone, schemes, ports and paths are refused
because they hide what is actually reached.

## Network precedence

`network_hosts` is tri-state and the tool's legacy `network` flag is a floor: a
profile can narrow it, never widen it.

| `allow_network` (from `spec.network`) | `profile.network_hosts` | result |
|---|---|---|
| `False` | any | **deny** — the legacy floor wins; no refusal, the declaration is simply unused |
| `True` | undeclared (`null`/absent) | **today's command, byte for byte**: Docker `--network {sandbox.docker_network or bridge}`, no network rule under seatbelt, no landlock network filter |
| `True` | `[]` declared | **no egress**: Docker `--network none`, seatbelt keeps `(deny default)` without `network-outbound`, landlock network ruleset with no allowed port |
| `True` | non-empty declared | **refused before spawn** (`sandbox_unsupported`): no backend here can pin a destination, and bridge/broad egress would widen the declaration |

`DEFAULT_PROFILE` therefore declares nothing, so every tool that exists today
runs the command it always ran. `network_hosts=[]` is the only spelling that
means no egress; nothing is inferred.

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

The seatbelt and Docker outputs are two pure generators (`seatbelt_profile`,
`docker_args`) asserted on Linux CI, so their shape is reviewable without a Mac
or a daemon. What each backend can express:

| declared | `sandbox-exec` | `docker` | `bwrap` | `landlock` |
|---|---|---|---|---|
| `fs_read` | system allowlist ∪ declaration | read-only bind mounts | whole root read-only | system allowlist ∪ declaration |
| `fs_write` | declaration only | read-write bind mounts | `$HOME` bind | declaration only |
| `network_hosts` | tri-state (above) | tri-state (above) | namespace only (`--unshare-net` for a declared no-egress) | TCP ports only |
| `env_allow` | caller's env scrub | `--env NAME` pass-through | **refused** | caller's env scrub |
| `max_memory_mb` | **refused** | `--memory` | **refused** | **refused** |
| `max_processes` | **refused** | `--pids-limit` | **refused** | **refused** |
| `max_cpu_seconds` | **refused** | **refused** | **refused** | **refused** |

`refused` is `sandbox_unsupported` raised before the spawn; it is never a
silent drop and never a reason to run the step unwrapped. The seatbelt rewrite
also narrows reads: `(allow default)` is gone, reads are the system allowlist
plus `fs_read`, and `network-outbound` is re-allowed only for the undeclared
case that keeps today's behaviour. A path declared outside `$HOME`/`$TMP` is a
`validation_error` on every backend, so a mistaken token cannot become a grant.

On Docker, `max_memory_mb` and `max_processes` become `--memory {mb}m` and
`--pids-limit`, `env_allow` becomes one `--env NAME` per name (never a value,
which the container reads from the plan's child environment), and a declared
`max_cpu_seconds` refuses the run because a CPU-time cap is not `--cpus`. A
write grant nested inside another one (`$TMP` under the default `$HOME`) is
mounted once, as the parent, rather than twice. The docker *client* keeps
`DOCKER_HOST`, `DOCKER_CONFIG`, `DOCKER_CERT_PATH`, `DOCKER_TLS_VERIFY` and
`XDG_RUNTIME_DIR` so a rootless or remote daemon can start; the container is
given none of the client's environment.

## Supported dimensions per backend

| backend | platform | fs read/write | network | hosts allowlist | seccomp | status |
|---|---|---|---|---|---|---|
| `landlock` | Linux ≥ 5.13 (ABI 1+); **spawn refused below ABI 4** | **enforced** | **TCP `connect()` by port only** (ABI 4+); a no-egress profile below ABI 4 refuses the run | **unsupported** — a manifest that declares hosts refuses the run | **enforced** (deny list, `SIGSYS`) | this slice (`64b`) |
| `bwrap` | Linux | enforced by bind mounts | namespace-level; `--unshare-net` for a declared no-egress | unsupported — refused | not applied | existing fallback, kept behind the backend setting |
| `docker` | Linux | legacy read-only mounts (narrower than a declaration) | tri-state `--network` | unsupported — refused | host-level | slice `64e` |
| `sandbox-exec` | macOS | keep-alive policy over the legacy surface until the deny-by-default rewrite lands | tri-state; `(deny network*)` for a declared no-egress | unsupported — refused | not applied | slice `64c` |
| Job Object | Windows | n/a | n/a | n/a | n/a | slice `64d` |

The Linux `landlock` row is deliberately narrow, and each limit is a refusal
rather than a silent downgrade:

- Landlock network rules can restrict `connect()` by **port**, not by
  destination address, so a host allowlist needs a network namespace plus a
  firewall — privilege the core does not take. Declaring `network_hosts` on
  this backend is an *unsupported capability* and the spawn is refused.
- The rules cover **TCP `connect()` only**. A confined tool can still `bind()`
  and listen, and UDP to an undeclared port is not blocked; if inbound
  exposure or UDP matters, that is a network-namespace concern and `64e`'s
  job, not a promise of this backend.
- A `fs_write` root grants create, overwrite, truncate and remove *inside*
  that root, and nothing outside it; it grants rename only **within a single
  directory**. A rename that changes the parent directory needs `_FS_REFER`,
  which no rule grants, so the kernel answers `EXDEV` — including a move
  between two subdirectories of the *same* declared root. Linking is refused
  the same way, and so is a move between two declared roots even though both
  sides are in the profile. That is deliberate: a refer right is what lets a
  move land outside the profile, and `64e` can revisit it if a tool genuinely
  needs cross-directory moves.
- Landlock network rules start at **ABI 4**. On ABI 1–3 (Ubuntu 22.04 ships
  5.15, which is ABI 1) a no-egress manifest cannot be enforced, so the
  backend **refuses every spawn** and `dt doctor` says so on that host instead
  of printing `fs=enforced` and running unsandboxed on the network dimension.
  The configured fallback there is the `bwrap` backend.

Setup runs in a helper **process**, not in `preexec_fn`. The helper applies the
profile, reports how long that took over a pipe, and only then `exec`s the
target, so the confinement still precedes `exec` and survives it. This choice
is load-bearing twice: a `preexec_fn` that blocks (a hung mount, a slow path
lookup) blocks `Popen` itself while it waits on the child's error pipe, so no
parent-side deadline can bound it, and `subprocess` documents `preexec_fn` as
unsafe when the parent is threaded, which `runtime.py` is. `setup_timeout`
bounds the helper's report; a helper that never reports back is killed and the
run is refused with `SandboxUnsupported`. Once the report arrives, `timeout`
covers the target; an overrun raises `SandboxTimeout` carrying the partial
stdout/stderr, so a slow tool is not misreported as an unenforceable capability.
A target that cannot be exec'd (missing or non-executable binary) is reported as
`SandboxUnsupported` as well, not as a tool exit.

`seccomp` is a **deny list**, not an allowlist: it kills on `ptrace`, `bpf`,
`userfaultfd`, `keyctl`, module loading, `setns`/`unshare`, and ptrace's
siblings `process_vm_readv`/`process_vm_writev`/`pidfd_open`/`pidfd_getfd`,
which otherwise reach the parent's memory and descriptors on a host with
`kernel.yama.ptrace_scope=0`. Landlock re-checks opens rather than duplicated
descriptors, so that deny list is load-bearing and a host with Yama disabled is
weaker than one with it enabled; treat `ptrace_scope=0` as an unsupported host
policy for this backend.

## Checking a host

```console
$ dt config set sandbox.backend landlock
$ dt doctor
...
sandbox:     landlock
sandbox_linux: abi=v7 backend=landlock fs=enforced hosts=unsupported (spawn refused) network=tcp-connect ports-only (bind/listen and UDP are not restricted) seccomp=enforced (deny list)
```

`dt doctor` reports what this kernel actually enforces; `unsupported` means a
manifest that declares that dimension will be refused at spawn time. It also
prints one `sandbox_tool:` line per tool that declares a profile, naming whether
that profile is enforceable on the configured backend (`refused: ...` otherwise),
so the refusal is visible before the step runs.

## What is recorded

Every isolated step that ran through a resolved plan carries one
`effective_sandbox` block in its executed step payload:

| key | value |
|---|---|
| `backend` | the backend that actually ran: `none` (unwrapped), `sandbox-exec`, `docker`, `bwrap`, `landlock` |
| `profile_sha256` | sha256 over canonical `{"backend": ..., "profile": {...}}`, so no two backends or declarations share a hash |
| `fs_read`, `fs_write` | counts of the resolved declaration — never the paths |
| `network_hosts` | `null` for undeclared, `0` for a declared no-egress, the count for an allowlist — never the hosts |
| `limits` | `max_memory_mb`, `max_cpu_seconds`, `max_processes` (`null` when unset) |

The block is the **plan**, not a claim that a backend enforced every dimension:
`backend: none` means the child ran unwrapped, and the counts describe what
`sandbox_profile.effective` resolved. A declaration a backend cannot express
never reaches this block — it refuses the spawn, and the refusal is audited as
`sandbox.unsupported`. `run_confined()` still returns the landlock profile it
applied plus `setup_ms`.

`dt run show <id>` prints one `sandbox:` line per step carrying the block, and
`--json` exposes it verbatim; a non-isolated step has no key at all (absence, not
`null`), and an in-process fallback does not get one either.

`sandbox.starts.<backend>` counts isolated children actually spawned. A
fail-closed refusal (unknown or unavailable backend) increments
`sandbox.denials.unsupported` and writes one chained `sandbox.unsupported` audit
row naming the backend, tool and refusal — never a start, and no executed step.
Backends do not classify their own denials yet, so no `sandbox.violation` row is
written today: a child they stop surfaces as a failed step with their error.
