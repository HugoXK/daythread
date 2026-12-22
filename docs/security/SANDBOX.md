# Sandbox capability manifests

Daythread tools that run isolated declare a **sandbox profile**: the filesystem,
network, environment and resource surface they are allowed to use. The profile is
the declaration; the platform backend enforces it (Landlock/seccomp on Linux,
seatbelt on macOS, Job Objects on Windows, bwrap as a configured fallback).

Status: **the run path consumes the profile** (slices `64a`-`64f` of `#64`).
`dt config set sandbox.backend <none|sandbox-exec|docker|bwrap|landlock|job-object>` selects
the backend; `dt config set sandbox.fallback <none|bwrap>` (default `none`)
enables the documented bwrap fallback for an unavailable Landlock backend; the
generators and the precedence rule below are enforced before a child exists,
and a declaration the backend cannot express refuses the run.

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
| `fs_read` | `[]` | extra read paths; nothing is granted implicitly — a caller that needs an interpreter or stdlib passes that path itself. `docker` mounts each root read-only, `sandbox-exec` adds it as a `(subpath …)` of `(allow file-read*)`, and `landlock` adds it to its read rules. `bwrap` keeps one whole-home surface and refuses a non-empty list by name |
| `fs_write` | `["$HOME", "$TMP"]` | writable paths only; empty list means no writes. A declaration that does not cover `$HOME` is refused by name on `docker`, `landlock` and `bwrap` (a directory grant cannot host the run database without widening the surface), while `sandbox-exec` enforces it and still grants the database by `(literal …)` |
| `network_hosts` | `null` | tri-state: **absent/`null` is undeclared** (the tool's legacy `network` flag decides, as it always did); `[]` is a declared **no egress**; a list is a declared allowlist — never "any host" |
| `env_allow` | `[]` | host environment names a step may read; secrets are injected only through this list, and the runtime builds the plan's child environment from base names plus these names (`_child_env`); `bwrap` accepts it and enforces it through the child environment passed by the runtime (`env=plan.environment()`), never via argv; a caller that invokes a backend directly must pass it to `run_confined(env=...)` — a backend never filters an inherited environment by itself. Names the plan sets itself (`HOME`, `TMPDIR`, `PYTHONPATH`, `PYTHONDONTWRITEBYTECODE`, `DAYTHREAD_HOME`, `USER`) are refused at validation |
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
| `True` | undeclared (`null`/absent) | **today's command**: Docker `--network {sandbox.docker_network or bridge}`, seatbelt re-allows `network-outbound` under its `(deny default)` base, no landlock network filter |
| `True` | `[]` declared | **no egress**: Docker `--network none`, seatbelt keeps `(deny default)` without `network-outbound`, landlock network ruleset with no allowed port |
| `True` | non-empty declared | **refused before spawn** (`sandbox_unsupported`): no backend here can pin a destination, and bridge/broad egress would widen the declaration |

`DEFAULT_PROFILE` therefore declares nothing, so every tool that exists today
runs the command it always ran. `network_hosts=[]` is the only spelling that
means no egress; nothing is inferred.

## Configured fallback

`sandbox.fallback` accepts `none` (default, also `off` or unset) and `bwrap`;
any other value is refused with `validation_error` naming the value before a
plan is built, whatever `sandbox.backend` is.

The fallback applies **only** when `sandbox.backend=landlock` and the kernel's
Landlock ABI is unavailable for the resolved network mode: ABI < 1 (no
Landlock at all), or a declared no-egress profile (`network_hosts=[]`, mode
`deny`) below ABI 4. With `sandbox.fallback=bwrap` the plan is built through
the `bwrap` backend (`backend="bwrap"`, `--unshare-net` for a declared
no-egress profile) and its digest/env describe the backend that actually runs.

bwrap must accept the very same profile: `env_allow` is enforced through the
plan's child environment passed as `env=plan.environment()`, never via argv. If
bwrap is not installed, or refuses a narrowed `fs_write`/`fs_read` or resource
limits, that refusal propagates unchanged and the run fails closed — it is
never unwrapped to `none`. When Landlock **is** available for the mode but
refuses the profile (for example a narrowed `fs_write`, resource limits or a
host allowlist), there is no fallback: the Landlock `sandbox_unsupported`
refusal propagates. With the setting unset, an unavailable Landlock raises the
same error as before.

`dt doctor` still reports the configured backend and whether each declared
profile is enforceable on it; a configured fallback does not make an
unsupported profile enforceable.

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
| Windows | `job-object` Job Object resource limits (`max_memory_mb`, `max_cpu_seconds`, `max_processes`) and tree kill; AppContainer/restricted token where available stays `64d` | `64f` |
| Docker | read-only mounts + network policy; never `--privileged`, never the Docker socket | `64e` |

Every backend reads the same resolved profile and refuses what it cannot
express before the spawn. `bwrap` still runs on the legacy file surface (whole
run home writable, package tree read-only), so a declaration that narrows it —
an empty `fs_write` (no writes), a grant of one subdirectory, or any `fs_read` —
is refused by name before a child exists; resource limits stay refused too.
`bwrap` accepts `env_allow` and enforces it through the plan's child environment
(`_child_env`, passed by the runtime as `env=plan.environment()`), never via
argv.


CI runs the native Linux backend in the `landlock-sandbox` job on
`ubuntu-24.04` (`tests.test_sandbox_linux`), requiring Landlock ABI >= 4 and
failing if any test is skipped; `docker`/`bwrap` keep their own jobs; macOS has
no hosted CI leg and Windows is covered by host-independent fakes.

### Bench

`TMPDIR=/tmp python3 scripts/bench_sandbox.py` runs 50 escape attempts (10 each:
`fs_read`, `fs_write`, `fs_rename`, `network`, `syscall`) through the Linux
Landlock + seccomp backend, then measures paired `shell.run` overhead between
the `landlock` and `none` backends. The budgets are 0 successful escapes,
setup p95 < 50 ms (nearest-rank over the 50 `setup_ms` samples) and
`shell.run` overhead < 100 ms (median paired delta over 7 runs).

`denials_by_kind` is the bench's own per-vector denial count; runtime-recorded
denials are `sandbox_violations`/`sandbox.denials.*` from slice `64i`. Non-Linux
or Landlock ABI < 4 hosts print `supported=false` with a reason and exit 2.

`sandbox-exec` enforces a narrowed declaration instead: the seatbelt policy is
`(deny default)` over the system read allowlist ∪ `fs_read` ∪ `fs_write` (a
write grant is readable) and over `fs_write`. The two blocks are not symmetric:
a read grant is readable but **not** writable, so coverage of the write block is
decided from `fs_write` alone — a `fs_read=("$HOME",)` does not satisfy it. The
policy also grants the run database `$HOME/daythread.db` and the `-wal`/`-shm`
siblings SQLite creates next to it by `(literal …)`, as harness files that
`fs_write` does not imply: the child always opens `--db`, and `tool_runner`
writes events, so a narrowed `fs_write` still opens the database while the rest
of the home stays unwritable — including under a read-only `$HOME`, where the
literal is the only thing that keeps the first SQLite open from being denied.

Docker mounts `fs_read` read-only and `fs_write` read-write (a grant nested
inside another, `$TMP` under the default `$HOME`, is mounted once as the
parent), but it can only bind whole directories. A read root that is also a
write root — `fs_read=("$HOME",)` against the default write surface — is
mounted once, read-write: the read-only copy would repeat the same
source:target pair and Docker refuses the container with `Duplicate mount
point` (rc 125). A `fs_write` that leaves out
`$HOME` — `()` or one subdirectory — cannot host the run database without
widening the declaration to the whole home, so `docker` **refuses that shape by
name** before the spawn instead of launching a container whose first SQLite
open fails. `landlock` refuses the same shape for the same reason (its rules
are directory grants too).

A path declared outside `$HOME`/`$TMP` is a `validation_error` on every
backend — including `none`, whose opt-out is isolation, not the declaration
checks: it resolves `$TMP` against the same `$HOME/tmp` root and refuses a
declared host allowlist by name, so a legal plan stays unwrapped while a
mistaken token fails closed on every backend. Because `/tmp` cannot
itself be declared, any declared `fs_write` replaces the legacy `/tmp` tmpfs
with exactly the mounts it names: the writable `/tmp` tmpfs belongs to the
undeclared (legacy) argv only.

On Docker, `max_memory_mb` and `max_processes` become `--memory {mb}m` and
`--pids-limit`, `env_allow` becomes one `-e NAME` per name (never a value, which
the container reads from the plan's child environment), the step's own temp
directory is handed to the container as `TMPDIR` (it lives under the home
mount), and a declared `max_cpu_seconds` refuses the run because a CPU-time cap
is not `--cpus`. The docker *client* keeps `DOCKER_HOST`, `DOCKER_CONFIG`,
`DOCKER_CERT_PATH`, `DOCKER_TLS_VERIFY` and `XDG_RUNTIME_DIR` so a rootless or
remote daemon can start. The container receives none of the client environment
except the names `env_allow` lists: exactly those names are forwarded as
`-e NAME`, and the container still reads each value from the plan's child
environment, never from the argv.

## Supported dimensions per backend

| backend | platform | environment | fs read/write | network | hosts allowlist | seccomp | status |
|---|---|---|---|---|---|---|---|
| `landlock` | Linux ≥ 5.13 (ABI 1+); **spawn refused below ABI 4** | plan's filtered child env (`_child_env`: base names + `env_allow`) | **enforced**; a `fs_write` that leaves out `$HOME` is refused by name (the run database cannot be hosted by a directory grant) | **TCP `connect()` by port only** (ABI 4+); a no-egress profile below ABI 4 refuses the run | **unsupported** — a manifest that declares hosts refuses the run | **enforced** (deny list, `SIGSYS`) | this slice (`64b`) |
| `bwrap` | Linux | plan's filtered child env (`_child_env`: base names + plan-set names + `env_allow`, passed by the runtime as `env=plan.environment()`; never in argv) | home writable bind, `/` read-only; a narrowed `fs_*` declaration is refused by name | namespace-level; `--unshare-net` for a declared no-egress | unsupported — refused | not applied | configured fallback when `sandbox.fallback=bwrap` (below) |
| `docker` | Linux | plan's filtered child env (`_child_env`) + `-e NAME` per allow-listed name | **enforced** from the profile: `fs_read` read-only mounts, `fs_write` read-write (a nested grant is mounted once as its parent); a `fs_write` that leaves out `$HOME` is refused by name (harness files, including the run database, are not implied); the undeclared profile keeps the home mount and the legacy `/tmp` tmpfs | tri-state `--network` | unsupported — refused | host-level | slice `64e` |
| `sandbox-exec` | macOS | plan's filtered child env (`_child_env`: base names + `env_allow`) | **enforced**: `(deny default)` over the system read allowlist ∪ `fs_read` ∪ `fs_write` (a write grant is readable), `file-write*` over `fs_write`, plus `(literal …)` harness grants for the run database and its `-wal`/`-shm` siblings (not implied by `fs_write`) | tri-state; `network-outbound` re-allowed only on the undeclared branch | unsupported — refused | not applied | slice `64c` |
| `job-object` | Windows | inherited from the plan's filtered child environment (base names + `env_allow`) | limits only: any declared `fs_read` or any `fs_write` differing from the default set is refused by name | limits only: any declared `network_hosts` or `allow_network=False` is refused by name | unsupported — refused | not applied | slice `64f` |

`job-object` enforces the **Windows Job Object resource limits** — `max_memory_mb`
(`JOB_OBJECT_LIMIT_JOB_MEMORY`, bytes), `max_cpu_seconds`
(`JOB_OBJECT_LIMIT_JOB_TIME`, 100 ns ticks) and `max_processes`
(`JOB_OBJECT_LIMIT_ACTIVE_PROCESS`) — plus `KILL_ON_JOB_CLOSE` for tree kill.
It does not confine the filesystem or network, so it accepts a profile only
when `fs_read == ()`, `fs_write` equal to `DEFAULT_FS_WRITE`
(order-insensitive), `network_hosts is None` and `allow_network=True`; a
declared fs or network dimension is refused by name before a spawn
(`job-object cannot enforce fs_write`, etc.). `env_allow` is accepted: the
plan filters the child environment with `_child_env` (base names, `HOME`,
`TMPDIR`, `PYTHONDONTWRITEBYTECODE` and allow-listed names present in the
client environment), the runtime starts the launcher with `Popen(env=...)`,
and the launcher's `CreateProcessW` keeps `env=None`, so the child inherits
that filtered block. A directly invoked launcher inherits the caller's
environment by definition and is outside the runtime contract.
`enforceability()` reports that matrix on every host; availability is a
`wrap_plan` check — off Windows it raises `ValidationError` naming Windows
and never falls back to an unconfined run. On Windows the launcher is
`python -m daythread.sandbox_windows --spec <base64url JSON> -- <command...>`:
it creates the job, applies the limits, starts the child with
`CREATE_SUSPENDED`, assigns it to the job, resumes it, waits and returns the
child's exit code. The launcher passes its own stdin/stdout/stderr handles
through to the child (`GetStdHandle`, `STARTF_USESTDHANDLES`,
`bInheritHandles=TRUE`) and fails closed when a standard handle is missing or
invalid, so `tool_runner` output reaches the parent pipe. Any Win32 failure
kills a created child, closes the job handle (killing the tree) and exits
non-zero without resuming an unassigned child. The call order and failure paths are tested with a fake kernel32 on
Linux; the native Windows test is skipped on CI (`Not run: native Windows Job
Object test`).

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
| `backend` | the backend that actually ran: `none` (unwrapped), `sandbox-exec`, `docker`, `bwrap`, `landlock`, `job-object` |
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

A plan that ran through a configured fallback adds two optional keys — absent
on every non-fallback plan, so the six-key block above stays byte-identical:
`fallback_from` (`landlock`) and `fallback_reason` (a deterministic ABI
sentence such as `landlock ABI 0 (<1)` or `landlock ABI 3 (<4 for declared no
egress)`). A fallback that ran increments `sandbox.fallbacks` and writes one
`sandbox.fallback` audit row whose detail names `requested`, `backend`, `tool`
and `reason`; `sandbox.starts.<backend>` counts the backend that actually ran
(`bwrap`), with no `sandbox.starts.landlock` and no `sandbox.unsupported` audit.

`dt run show <id>` prints one `sandbox:` line per step carrying the block, and
`--json` exposes it verbatim; a non-isolated step has no key at all (absence, not
`null`), and an in-process fallback does not get one either.

`sandbox.starts.<backend>` counts isolated children actually spawned. A
fail-closed refusal (unknown or unavailable backend) increments
`sandbox.denials.unsupported` and writes one chained `sandbox.unsupported` audit
row naming the backend, tool and refusal — never a start, and no executed step.
Backends classify two denial shapes: a Landlock child killed by `SIGSYS`
records a `sandbox_violations` row with `kind="syscall"`, and a Windows
`job-object` launcher failure records `kind="launcher"`; timeouts, wrap
refusals and ordinary non-zero exits write none. Each recorded row also writes
one chained `sandbox.violation` audit row and increments
`sandbox.denials.<kind>`.
