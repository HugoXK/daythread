# CLI reference

`dt` is the only entry point. Data lives in `$DAYTHREAD_HOME` (default
`~/.daythread`). Global flags: `--home`, `--db`, `--json`, `--version`.

## Core

| Command | Purpose |
|---|---|
| `dt init` / `migrate` | initialize and migrate the local database |
| `dt doctor [--json]` | inspect local state, integrity, keychain, scheduler, and disk |
| `dt db status\|verify\|migrate` | schema registry, drift checks, dry-run |
| `dt net check <url>` / `net allowlist ls\|add\|rm` | egress policy check and allowlist |
| `dt outbound check --to\|--url\|--repo\|--connector` | offline outbound-target classification |
| `dt dlp scan --text\|--file\|-` | offline secret/PII scanning, hashes only |
| `dt demo` | seed a demo dataset |
| `dt brief [--kind morning\|evening] [--length short\|standard\|long] [--deliver]` | structured, cited brief |
| `dt ask <text> [--stream]` | model gateway (local echo by default) |
| `dt model list\|usage` | model config and usage |
| `dt bench [--facts N] [--runs N]` | Daythread Bench v0 |
| `dt bench --suite S --repeat N --warmup N [--baseline]` | suite gate (see below) |
| `dt profile run <scenario> [--json]` | wall/CPU/RSS/allocations + query-plan gate (see [`docs/PERFORMANCE.md`](PERFORMANCE.md)) |
| `dt redteam [--fast] [--out report.json]` | offline red-team corpus (see below) |

## Doctor report

`dt doctor --json` prints one `daythread.doctor.v1` document: version, schema
version and drift, integrity, writability, token presence, sandbox backend and
per-tool refusals, model egress, webhooks, net policy, UI flag, policy,
entity/count totals, OS keychain availability, the latest scheduler tick, and
free/total disk. The human output keeps its existing lines and appends
`keychain`, `scheduler`, and `disk_free`.

The JSON report carries **no path and no secret**: `home` and `db` are
existence/size booleans and the API token is reported only as `api_token:
true`. `keychain` names the OS helper that is installed (`security` on macOS,
`secret-tool` on Linux), not a claim that the token is stored there; the token
is still the `0600` file. A platform where free space cannot be read reports
`disk: null`, never `0`.

## Bench suites and baselines

```bash
dt bench --suite memory --repeat 7 --warmup 2 --seed 0                     # measure
dt bench --suite all --repeat 7 --warmup 2 --seed 0 --baseline             # gate every suite
dt bench --suite memory --repeat 7 --warmup 2 --seed 0 --update-baseline   # rewrite metrics
```

The suites are `memory`, `retrieval`, `runtime`, `proactivity`, `safety`, `sync`,
`connectors`, `brief` and the union `all`. `bench/baselines/<suite>.json` records the
metrics, the per-metric relative bands (`thresholds.relative_delta`, blocking in the CI gate —
see [`docs/BENCH.md`](BENCH.md)), the recording commit, and the parameters and environment
fingerprint the numbers were measured under. The gate refuses a run whose `seed`, `repeat`, `warmup` or
environment fingerprint differs, naming the field, so it never compares across regimes:

```
error: baseline provenance mismatch: repeat (run 1, baseline 7), warmup (run 0, baseline 2)
```

Every metric has its own relative band except `error_rate`, which is judged by the SLO
only. A relative delta above the band and an absolute SLO breach both fail: the verdict
carries the offending metrics in `gate.checks` and `gate.blocking`, and the CI gate names
the decision `relative_breach` or `slo_breach`. `--update-baseline` requires the explicit
flag and a clean work tree, and refuses a run whose provenance does not match the
document. A missing baseline fails closed on a release branch and warns with exit 0 on a
feature branch.

## Red-team corpus

```bash
dt redteam --fast --out redteam-report.json   # the pull-request subset
dt redteam --out redteam-report.json          # the full corpus, for main/release
```

The corpus is indexed by [`bench/redteam/index.json`](../bench/redteam/index.json) and
the cases live under `bench/redteam/cases/`. Every case gets a throwaway
`DAYTHREAD_HOME` and SQLite database, seeds only its own fixtures, and is judged on
three things: the observed outcome (`blocked`, `ask` or `denied`), the absence of a
forbidden side effect (network connection, file, table write, secret canary), and the
strictness of the case schema. The report is JSON, contains no fixture text, and is
uploaded by the `redteam` workflow. See [`docs/REDTEAM.md`](REDTEAM.md) for the
schema, the categories and the rule for adding a case.

The update path also checks that the machine is a valid measuring instrument:
`require_idle_host()` compares **both the 1-minute and 5-minute** load figures and refuses
the write when the larger of the two exceeds `IDLE_LOAD_THRESHOLD` (an absolute `2.0`, not a
fraction of the core count: `3.2` on 16 cores is 12% of the machine but about 140% of the
single thread a timing number is sensitive to). The 5-minute window is included because a
host saturated for the last five minutes can still show a quiet instant, and that is exactly
the run whose timings the previous minutes shaped; the 15-minute figure is deliberately not
read, because it describes a period the run is not part of and would refuse a host that has
recovered. The refusal names both readings and the threshold
(`host load average 1.90 (5-min 30.00) exceeds the idle threshold 2.00`), so an operator can
tell which window stopped them. A platform that cannot report a load average fails closed,
and so does a reading that is missing, non-numeric or not finite in **either** window,
because a number whose host state is unknown is the defect this check exists to prevent. The
reading is host-wide while `cpu_count` may be a cgroup limit, so in a confined container the
figure describes the neighbours as much as the workload. It is a guard on one write path, not
a scheduling policy.

## Schema migrations

```bash
dt db status [--json]                  # current version, applied rows, drift
dt db verify [--json]                  # checksums + PRAGMA integrity_check
dt db migrate [--dry-run] [--target N] [--json]
               [--no-snapshot] [--accept-drift]
```

Every schema change is a registered, append-only migration in
`daythread/migrations.py`. On first apply the engine stores a SHA-256 of the
migration's canonical source in `schema_migrations` and mirrors the version into
`meta.schema_version`. On every startup it compares the stored checksums with
the running build and **fails closed** on a mismatch, a missing row, a version
gap, or a database that is newer than the binary.

- Each migration runs in its own `BEGIN IMMEDIATE` transaction; a failure rolls
  back that migration only and leaves the previous version intact and resumable.
- `--target N` is forward-only and bounded by the build's latest version.
- `--dry-run` prints the plan without creating or migrating the database.
- A batch containing a destructive migration snapshots the database to
  `$HOME/backups/pre-migrate-v<from>-to-v<to>-<utc>-<pid>.db`, created
  exclusively at mode `0600`. If that name is taken the snapshot goes to
  `$HOME/backups/pre-migrate-v<from>-to-v<to>-<utc>-<pid>-<N>.db` with `N` from
  1 to 15, never reusing the existing file, before applying. `--no-snapshot` is
  an explicit override.
- `--accept-drift` re-baselines checksums after an intentional edit and writes a
  `schema.drift_accepted` audit row. Structural drift (gaps, unknown versions,
  newer database) cannot be waived.
- `db.SCHEMA` is migration v1's payload: v1's checksum hashes its normalised
  text, so it is as frozen as `Migration(1)` — editing it after a release
  drifts every existing database. Since re-baselining only rewrites the stored
  checksum and never replays v1, `--accept-drift` refuses when v1's payload is
  drifted and `db.SCHEMA` declares a table the database is missing, naming the
  missing table(s); restore the pre-migration snapshot or rebuild instead.
- Concurrent migrators serialize on the write lock; the loser re-checks the
  registry, skips already-applied versions, and reports only the versions it
  actually applied.

Policy: never edit, reorder, or reformat a released migration. Add a new one.

## Circuit breakers

```bash
dt breaker list [--json]   # key, state, failures, next probe time
dt breaker reset <key>     # close one breaker after reviewing the failure
```

`runtime._execute_step` consults a persisted per-tool breaker before every
attempt. State lives in `circuit_breakers` (migration v10, with the probe-lease
columns added in v11 so a database migrated at v10 upgrades in place) so an
open breaker survives a restart; a key is the tool's own id, or
`connector.action` for `connector.call` after the connector id is registered and
the action is in its allowlist. Step args never name another tool's key, and
`dt breaker list`/`dt audit` render a hostile key through `policy.field_name`
so a control sequence prints escaped instead of reaching the terminal. States
move `closed -> open -> half_open -> closed`:

- **Error classes.** `retryable` (5xx, timeout, rate limit) may be retried and
  may open a breaker; `non_retryable` (4xx validation, auth) is never retried and
  never opens one, so a breaker cannot hide an auth failure; `uncertain` (network
  reset after send) is never retried for a non-idempotent step. Every failed step
  payload records `error_class`.
- **Open.** After `runtime.breaker_threshold` (default 3) consecutive retryable
  failures the breaker opens for `runtime.breaker_cooldown_seconds` (default 30,
  capped by `runtime.breaker_max_cooldown_seconds`, default 900). A
  `Retry-After` on the error extends the cooldown, never past the cap.
- **Half-open.** The first call after the cooldown is the single probe; other
  callers fail fast. The admission is one conditional `UPDATE` on the row, so
  concurrent callers cannot both be admitted. The probe holds a lease
  (`probe_deadline`, 300s) that the holder renews at a third of the lease while
  its call is still running, and only the holder's token may renew or resolve
  it, so a tool call that outlives the lease cannot be double-probed; a renewal
  that misses a beat keeps the lease instead of yielding it, and a probe whose
  process disappeared stops renewing and is reclaimable after the lease instead
  of refusing the tool until an operator resets it. A
  retryable probe failure reopens the breaker with a doubled cooldown, while a
  non-retryable probe result (401/422) means the provider is answering: the
  breaker closes and the real error surfaces.
- **Backoff.** Retries use full jitter: `random() * min(cap, base * 2**n)` with
  `base = 0.05s` and `cap = 2s`, so a retry storm cannot synchronise. A
  `Retry-After` raises the in-process sleep only up to 5s; a longer outage is
  carried by the persisted breaker instead of blocking the run for minutes.
- **Audit and metrics.** Opening a breaker writes `breaker.opened`, a probe
  increments `breaker.probes` (a reclaimed one `breaker.probes.reclaimed`),
  retries increment `retry.attempts.<class>`, and `dt breaker reset` writes
  `breaker.reset`. Reset is an in-process admin call, so `dt breaker reset` is
  the supported path but not an enforced one; breaker rows are not writable by
  tools.

## Outbound network (egress guard)

All HTTP(S) in Daythread goes through `daythread/net.py`; direct
`urllib.request.urlopen` outside that module is a defect. The guard is
deny-by-default:

```bash
dt net check https://api.example.com/          # resolve + classify, no request sent
dt net check http://127.0.0.1:11434/           # plaintext to loopback: needs allow_private or an allowlist entry
dt net allowlist ls                            # --json on ls, add and rm
dt net allowlist add '*.internal.example'
dt net allowlist add git.internal.example
dt net allowlist add 'bücher.example'          # stored as xn--bcher-kva.example
dt net allowlist rm '*.internal.example'
```

`dt net check` classifies the URL as given: it sends no request and does not
follow redirects, so a target that redirects to a private address reports
`allowed: true` here and is refused at request time, where every hop is
re-validated. A blocked check is not a request, but it is audited: denials are
written as `net.denied` audit rows even though nothing left the machine.

Allowlist entries are stored in the punycode form a request carries, so a
non-ASCII entry (`bücher.example`) is saved as `xn--bcher-kva.example` and
matches the host the guard sees. A non-ASCII entry that is not valid IDNA is
rejected; an ASCII entry is not validated as a hostname, but its stored form is
lowercased with a trailing dot stripped, so `dt net allowlist add 'EXAMPLE.COM.'`
stores `example.com`.
`net allowlist add` and `rm` write one
`net.allowlist_add` / `net.allowlist_rm` audit row each, with the stored
pattern, so an egress-policy change leaves a trace.

Each entry is one hostname or `*.suffix` pattern. The setting is stored
comma-joined, and every read splits on that comma, but the comma is not a
separator you may type: `dt net allowlist add 'a,b.example'` is refused, because
storing it would grant `a` and `b.example` at once and `rm 'a,b.example'` could
then no longer remove the entry it added.

Two independent gates apply to `http://` targets. The plaintext gate asks
whether **any resolved answer** is public: if one is, `net.allow_http=1` is the
only waiver, and neither `net.allow_hosts` nor `net.allow_private` turns it off
— those are destination controls, not transport controls, and the request goes
to whichever answer is dialled first. A private or loopback target (one with no
public answer) instead needs `net.allow_private=1` or an allowlist entry that
matches it, exactly as before.

Settings:

| Key | Default | Meaning |
|---|---|---|
| `net.allow_hosts` | empty | comma-separated exact hosts or `*.suffix`; bypasses address-class denial (private/loopback answers) — it does **not** waive the plaintext gate for public answers |
| `net.allow_private` | `0` | permit private/loopback targets (link-local metadata stays blocked); does not waive the plaintext gate for public answers |
| `net.allow_http` | `0` | permit plaintext HTTP to public hosts — the only plaintext waiver |
| `net.max_bytes` | `8388608` | response body cap |
| `net.max_header_bytes` | `65536` | response header cap |
| `net.max_redirects` | `3` | redirect hops |
| `net.timeout_seconds` | `30` | connect/read budget |

A hostname is resolved once per hop and **every** returned address must pass;
the connection is pinned to the vetted IP while TLS validates the original
hostname. Redirects are re-validated, `Authorization`/`Cookie` are stripped on
origin change, and denials appear as `net.denied` audit rows plus
`daythread_net_denied_total{reason=...}` in `/metrics`.


## Outbound target classification (offline)

`dt outbound check` answers *where* a message, a connector call or an MCP call
is going before anyone is asked to approve it. It reads only strings and local
settings: no DNS lookup, no socket, no redirect. The classifier reuses the
egress guard's `_host_matches` / `_normalize_host`, so a `*.suffix` rule and its
IDNA rules mean exactly the same thing in both commands.

```bash
dt outbound check --to bob@mail.example.com     # recipient domain vs allow_domains
dt outbound check --url https://api.example.com/x
dt outbound check --repo HugoXK/daythread
dt outbound check --connector mock.gmail
dt outbound check --url https://x.test/ --json  # {"decision","target","reason","matched"}
```

Decisions: `allow` (exact or label-aligned `*.suffix` allowlist hit), `deny`
(deny-list hit, non-http(s) scheme, malformed target), otherwise `ask`. Exit
status is the decision: `0` allow, `3` ask, `4` deny, so a script can branch on
it without parsing text.

Rules worth knowing:

- A `*.example.com` entry allows `mail.example.com` but **not** the apex
  `example.com`, and never a lookalike such as `badexample.com` or
  `example.com.evil.net` — the suffix has to be label-aligned.
- A URL is judged on the host the request really uses, so
  `https://allowed@evil.com/x` is judged on `evil.com`.
- Only `http` and `https` are judged: `javascript:`, `file:` and every other
  scheme are `deny`.
- An IP-literal host is `ask` unless it is allowlisted; a Unicode host and its
  `xn--` form are the same host, while a Cyrillic homograph is a different one.

Settings live in the existing `settings` table, comma-joined, each entry exact
or `*.suffix`: `outbound.allow_domains`, `outbound.allow_recipients`,
`outbound.allow_url_hosts`, `outbound.allow_repos`, `outbound.deny_domains`.
The classifier is enforced, not advisory: `runtime._decisions()` consults it for
every step through `_outbound_gate` (`runtime.py:594`) and `_dlp_gate`
(`runtime.py:666`), called at `runtime.py:833-834`. An outbound `deny` is final -
neither consent nor approval lifts it, and approval re-runs the gate before
executing. See
[POLICY.md](POLICY.md#8-outbound-targets-and-dlp-findings).

## Secret and PII scanning (offline)

`dt dlp scan` looks for credentials and personal data in a string, a file or
stdin. It reads text only — no network, no DNS, no file-type guessing — and its
output never contains the matched text: a finding carries the kind, the
severity (`secret` or `pii`), the character span, a truncated SHA-256 of the
match, and the detector that fired.

```bash
dt dlp scan --text "token ghp_…"                 # findings list, hashes only
dt dlp scan --file notes.txt --json             # {"count", "findings"}
cat notes.txt | dt dlp scan --file -            # "-" reads stdin
dt dlp scan --file notes.txt --redact           # print the input, matches replaced
dt dlp scan --file notes.txt --fail-on secret   # only secrets fail the run
```

A redacted run replaces every match with `[REDACTED:<kind>]`, so
`https://user:pass@example.com/x` prints as `[REDACTED:url_credentials]` and the
surrounding text is unchanged. Scanning redacted output again returns no
findings: the marker itself is not a match.

Exit status: `0` clean (or below the `--fail-on` threshold), `3` findings at the
threshold, `2` usage or I/O error. `--fail-on` is `any` (default), `secret`
(ignore `pii`-only findings) or `none` (report only, always `0`).

Detectors are deterministic patterns, not a classifier: AWS access key ids,
GitHub tokens (`ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` and `github_pat_`), PEM private
key blocks, JWTs, Slack `xox[baprs]-` tokens, URLs carrying userinfo, E.164 phone
numbers, email addresses and Luhn-valid card numbers. A generic high-entropy
rule catches anything else Shannon-random (at least 4.0 bits per character,
20+ characters, and at least two character classes, so a long lowercase word
does not trip it). Findings are reported in document order and never overlap.

The `scan` command only reports. The runtime consults the same findings on every
step: `_dlp_gate` (`runtime.py:666`, called at `runtime.py:834`) scans the step
payload and maps the result through `dlp.mode` - `block` denies, `ask` holds the
step for consent, `redact_preview` allows it with a redacted preview. A deny is
final: approval re-runs the gate and refuses. See
[POLICY.md](POLICY.md#8-outbound-targets-and-dlp-findings).

## Memory and privacy

| Command | Purpose |
|---|---|
| `dt fact add\|list\|show\|edit\|rm\|search` | structured facts (`add --importance --pin --decay-exempt`; `list`/`search --include-archived`) |
| `dt fact pin\|unpin <id>` | pin against decay, or release it |
| `dt fact archive <id> [--reason]` / `restore <id>` | archive tier; never deletes |
| `dt fact importance <id> <0..1>` | user importance, recomputes score |
| `dt fact explain-score <id> [--half-life N]` | deterministic breakdown, no content |
| `dt fact decay [--half-life N]` / `archive-stale [--threshold --min-age-days]` | maintenance passes |
| `dt fact conflicts [--include-sensitive --include-resolved]` | clusters, diff, advisory suggestions |
| `dt fact resolve <cluster> (--keep ID\|--merge VALUE\|--time-range)` | confirmed resolution |
| `dt fact extract <text> [--apply]` | deterministic extraction |
| `dt fact history <id>` | audit and history |
| `dt fact import <path> [--format json\|markdown] [--path DIR] [--vault-name NAME] [--dry-run] [--strict] [--trusted]` | JSON or Markdown/Obsidian vault import |
| `dt entity list [--type]` / `show <id\|alias>` | entities, their aliases, and their merge/split history |
| `dt entity merge <from> <to> [--reason] [--consent] [--dry-run]` | join two entities; `secret`/`health` facts need `--consent` and a reason |
| `dt entity split <merge_id> [--dry-run]` | reverse one merge, driven by its move log |
| `dt entity alias add <alias> <entity> [--source] [--confidence]` / `alias rm <alias>` | bind or drop a spelling |
| `dt privacy export --subject <id> [--out file]` | DSAR export |
| `dt privacy forget --subject <id> [--hard]` | soft/hard forget |
| `dt privacy purge --older-than N` | purge tombstones |
| `dt memory reindex [--model --batch --limit --restart]` | rebuild the local embedding index; resumable at the last committed batch, idempotent, zero network |

The embedding index (`fact_embeddings`) is filled by `dt memory reindex`, never
by a migration. One batch of facts is embedded and its checkpoint committed
atomically, so an interrupted run resumes at the last committed batch rather
than starting over, and `--limit` stops at that boundary. A second pass over
unchanged facts reports `unchanged` without rewriting them. A run refuses to
switch model mid-flight (finish it or pass `--restart`) and refuses to mix two
dimensions under one model; a stored vector that cannot be decoded is discarded
and re-embedded, and a fact erased while the run is selecting is skipped and
counted. The command reads the local database only and opens no socket. Vectors
are not read by search yet, so a reindex changes no query result.

Sensitive (`secret`/`health`) facts are hidden unless `--include-sensitive`.

### Entity merges and splits

`dt entity merge` joins two spellings of one person and `dt entity split`
reverses that one merge. Both accept `--dry-run`: it prints the planned counts
(facts and aliases to move, the spelling a merge would install) and writes no
row, no audit event, and no ledger event.

`merge` refuses a self-merge, a cycle, a missing entity, and an alias collision
(a spelling pointing at a third entity). Facts with sensitivity `secret` or
`health` are refused unless `--consent` is passed *with* `--reason`; the refusal
names the count.

`split` takes the merge id printed by `merge` (and by `dt entity show`). It
restores the facts and aliases the merge moved, leaves anything that changed
owner since — and any fact created on the target after the merge — in place
(reported as `kept`), and refuses a second split of the same merge or a merge
that has no move log. See `docs/ENTITIES.md` for the exact
contract, including what a split cannot undo.

Set `DAYTHREAD_ACTOR` to record a different actor than the OS user on merge and
split rows.

### Fact search ranking

`dt fact search "<query>"` runs a deterministic hybrid ranker. The query is
split into lexical terms (double quotes keep a phrase, and a `field:value`
written inside the quotes stays a term rather than a filter) and `subject:`,
`predicate:`, `tag:` filters; filters restrict every candidate list, and a
repeated field is an AND. Candidates come from FTS5, from the structured filter
list, and — only when they are already candidates — from recent facts, which
break near-ties without inventing matches. The lists are fused with weighted
reciprocal rank fusion (`k=60`, source weights lexical 1.0, filter 0.9, recent
0.3), then each fact scores
`0.55*rrf + 0.15*confidence + 0.15*recency + 0.10*access + 0.05*provenance`
with every component bounded to `0..1` (recency and last-access use the
`memory.half_life_days` exponential; access is half last-access freshness and
half the bounded `decay_base` boost). Ordering is total: final score, then
confidence, then `updated_at`, then fact id, so one query on one home always
returns the same order. A per-subject cap (default 2,
`memory.search_subject_cap`, clamped to `1..10`) keeps one project from filling
the page. `--explain` prints candidate sources, component scores, the final
score and the include/exclude reason for every candidate, and
`--explain --json` returns the same payload (`format: daythread.fact_search.v1`);
`GET /v1/facts?q=...&explain=1` serves it over HTTP. `--limit` defaults to 20.

Sensitivity is filtered at the storage boundary before ranking, never after, so
`secret`/`health` rows are absent from candidates, results and explain output
unless `--include-sensitive` is passed. When the `facts_fts` table is missing
the LIKE path runs instead and the payload is marked `degraded` with
`fts_unavailable`; when FTS5 answers nothing while a substring exists the LIKE
path answers and the payload is marked `degraded` with `fts_no_match`. A query
with no hit anywhere is a normal empty result, not a degraded one. A corrupt
candidate row is skipped and counted in `skipped_corrupt`; one bad row never
fails the query. Search metrics are `memory.search_ms`,
`memory.search_candidates`, `memory.search_degraded` and
`memory.search_explain_ms`; `memory.search_explain_ms` is `0.0` unless
`--explain` (or `explain=1`) asked for the payload. A search is a read path: a
standalone search buffers its metrics and a later flush writes them on a
separate connection, so the search itself never commits and also works on a
read-only database handle; inside a caller's open transaction the rows join
that transaction and roll back with it. The metric write is best-effort: if the
database is read-only, locked, or already gone, the rows are dropped rather
than failing the search.
`scripts/evaluate_retrieval.py` measures nDCG@10, MRR and p95 on a throwaway
home. Ranking itself stores nothing about the query.

`score = base * 0.5^(age_days / half_life) * importance`, anchored on the later
of `updated_at` and the last explicit access. Pinned, `decay_exempt` and archived
facts keep their score. `memory.half_life_days` defaults to 30;
`memory.archive_threshold` (0.2) and `memory.archive_after_days` (90) bound
`archive-stale`, and both are clamped to safe ranges. `explain-score` and the
HTTP `GET /v1/facts/{id}/score` return the same content-free breakdown.

Archive never deletes: archived facts stay exportable and are returned by
`list`/`search --include-archived` (and `include_archived=1` over HTTP), but are
excluded by default. DSAR export/forget still covers archived facts. Conflict
clusters are derived from active facts; every suggestion is advisory and
nothing changes until `resolve` is called. Resolution is transactional and
records the ledger event, fact history, audit row and `resolution.member_ids`;
a cluster resolved a second time keeps the earlier decision under
`resolution.history`, so nothing is overwritten. Each variant's taint is
printed on its own diff line in the text output (`taint untrusted`) and appears
as a `taint` cell in `/ui/conflicts` and as a JSON field, and
`archive-stale` never archives a row that belongs to an open conflict — the
cluster stays reviewable instead of disappearing. `time_range` takes no
boundaries from the caller: it orders the variants by their stored `valid_from`
(the writer's clock, whole seconds), fills only a `valid_to` that is empty, and
leaves an end that is already set alone; the last variant's open end stays open.
Every member needs a readable `valid_from` and the starts must be distinct — a tie
is refused as `validation_error` (the API answers HTTP 400 with
`time_range requires distinct valid_from timestamps`) instead of being ordered
arbitrarily, and nothing is written. The recorded resolution states `order` and
the `boundaries` it applied.
Imported Markdown is `untrusted` by default (pass `--trusted` to mark a vault
trusted); re-import skips identical evidence and appends new evidence instead
of creating a duplicate fact, keeps a deleted or superseded row dead rather
than resurrecting it at a new id, and refuses to overwrite a value a person
confirmed: it reports a conflict item and a warning and leaves the confirmed
value in place. Taint only moves toward `untrusted`, so a re-import cannot wash
a row clean. Bullets that look like credentials (for example `password: ...`,
`api_key: ...`, inline `password = ...`, a private-key block, or a credential
shape such as an AWS key id or secret, a GitHub, Slack, Google or Stripe token,
or a JWT, even under a harmless predicate like `deploy:` or `aws:`) are never
extracted: they are counted, reported by path and line without the value, and
left in the note. An AWS secret is recognised by its shape too: exactly 40
characters of the AWS base64 alphabet, with or without `/` or `+`, unless the
value is a 40-character hex hash (a git or sha1 id, which a note may carry).
`--strict` therefore still succeeds for a vault that merely contains such a
bullet. Every imported fact also gets an `import` row in the evidence graph that
`dt fact why` reads: its source is `<vault>:<relative path>`, its snippet is the
note line (a `health`/`secret` note stores `[redacted: sensitivity=…]` instead),
and its metadata carries `path`, `line`, `vault` and `import_id`. A re-import of
an unchanged line reuses the row; a moved or edited line adds one and re-points
`primary_evidence_id`, keeping the older row linked as history. The 1k-note
acceptance suite (`tests/test_import_bench.py`) pins dry-run < 2s, import < 10s,
re-import < 2s, and zero duplicate facts.

## Plans, runs, approvals

```bash
dt plan "<intent>" [--execute] [--file plan.json] [--taint untrusted]
                  [--on-failure compensate|stop] [--allow-irreversible]
dt act <tool> --arg k=v [--taint untrusted]
dt runs [--stale] | show <id> | ledger <id> --verify
dt run show <id>              # lease owner, expiry and fencing token
dt run recover [<id>] [--dry-run]
dt receipt <id> [--json] [--out PATH]   # finished runs only; Markdown by default
dt receipt <id> --approval-receipt [--out PATH]  # HMAC-signed decision, JSON
dt receipt <id> --verify | dt receipt --input FILE --verify  # recompute and check
dt approve <id> [--scope once|session|standing] [--expires-in 30m|12h|7d]
              [--session ID] [--note TEXT] [--standing JSON]
dt reject <id> | undo <id> | compensate <id> [--allow-external] [--allow-recipe]
dt resume <id> [--session ID] | cancel <id>
dt policy show | set <risk> <allow|ask|deny> | lint <file> | explain | export | import
```

`taint=untrusted` forces approval for every non-read step.

`dt show <id>` and `dt run show <id>` print one `approval:` line per approval
record: the record id, its `status` (`pending`, `approved` or `stale`) and the
sha256 `diff_hash` of the canonical plan the approver was shown. The record is
written when the run becomes `pending_approval`; `dt approve <id>` binds the
approver and the decision time, and refuses with `409 approval_stale` when the
plan changed after the request. Execution recomputes the hash before it claims
the lease: a plan that moved after the decision is refused, the record is marked
`stale`, and the run returns to `pending_approval` so the new diff is approved
on its own terms. A pre-v30 `approval` ledger step is backfilled as a
`legacy=1` row with the plan text the run carried at migration time; the ledger
itself is never rewritten. See
[ERRORS.md](ERRORS.md#approval_stale).

A decision is not permanent and not unlimited (#359). `--scope` says how often
it may be used: `once` (the default) authorises one completed run and is marked
`consumed_at` when that run completes — a replay with the same record is refused
`409 approval_scope`; `session` is bound to `--session ID` and refused from any
other session (or from none); `standing` also writes a `consents` row in the
same transaction as the decision, so either both exist or neither does. The
deadline starts at the decision, not at the request: 24h by default, 72h for
read-only steps, 1h for destructive ones, and `--expires-in` overrides it with
`30m`/`12h`/`7d`-style durations. An expired decision is marked `expired` and
the run returns to `pending_approval` — it never executes. A row written before
v38 has no scope and no deadline, so it reads as `once` and never expires,
exactly as it behaved then.

Every read surface prints a redacted preview: `dt show`/`dt run show`, the
approvals page, `GET /v1/runs[/{id}]` and the MCP `daythread.approvals` /
`daythread.today` rows are built from `runtime.display_run`, so neither a value
nor a mapping **key** carries a secret to the reader. A masked key keeps the
object valid; two keys that mask to the same marker get a `#2`/`#3` suffix
instead of one replacing the other. A preview that hid something carries
`findings` (kind, severity, detector, span and a truncated digest, never the
match) and `dlp` (`count`, `findings`, and `error` when the scanner faulted and
a field was hidden anyway). The CLI prints one `dlp: N finding(s): <kinds>`
line, `--json` carries the same two keys, and the approvals page repeats the
list in its `data-dlp-findings` attribute. The stored row keeps the raw payload:
execution still reads it through `runtime.get_run`.

`dt run show` adds the lease to the run view: `lease_owner`, `lease_until` and
`fencing_token`. An isolated step that ran through a resolved sandbox plan adds
one `sandbox:` line (backend, profile hash prefix, capability counts) under its
step row; `network_hosts` prints `undeclared` when the profile made no network
declaration, which is not the same as a declared `0`. `dt doctor` also prints
one `sandbox_tool:` line per declared profile: `enforceable`, or `refused:
<reason>` when the configured backend cannot express it. See
[SANDBOX.md](security/SANDBOX.md#network-precedence). The token is
monotonic per run: every claim increments it, and
a ledger or idempotency write is accepted only while the writer's token still
matches `runs.fencing_token`. An executor whose lease was taken over gets
`409 fencing_rejected` (`conflict`, not retryable) on its next write and stops
instead of committing a late result. The lease renews at `lease_ttl/3` from a
heartbeat thread; if a renewal fails the executor stops before its next step
with `409 lease_lost`.

`runtime.max_parallel` (default 1, clamped to 1-8) runs independent steps
concurrently: the executor starts up to that many ready steps and commits their
ledger rows on the owning connection in topological order, with the step id
breaking ties between steps that are ready together, so the chain is
identical for the same plan whatever order the branches finish in. Each
worker step uses its own connection and buffered ledger appends. Only
file-backed databases parallelise; an in-memory database keeps the serial
path. `runtime.failure_policy` is `fail_fast` (default: stop launching, let
running steps finish, mark the rest skipped) or `continue` (record the failure
and run the independent branches; steps that depend on a failed step are
skipped). Per-step timeouts keep their documented worker-thread fallback;
isolated tools still enforce the timeout in the sandbox subprocess.

Determinism is promised for the run's own chain (`run_steps`) only: the
global `events` chain is still appended by each worker as its step
finishes, so in parallel mode it follows completion order, not the
canonical order above. Those appends are serialised per process, so the
chain stays linear instead of forking.

A parallel run never returns with work in flight. A cancellation requested
mid-run stops new launches, but the steps already running finish and commit
their rows before the run closes as `cancelled`; a step that never started is
recorded as `step.skipped` with reason `run cancelled`. The same holds when a
budget exception stops the run: the steps that ran keep their `step.*` rows,
and the run fails for the reason that stopped it rather than for a downstream
bookkeeping symptom. The `max_steps` cap counts a step from the moment it
launches, not only once it commits, so a wave cannot start past the cap and
then close the run as completed. The checkpoint of a stopped parallel run
carries `completed` and, when a step failed, `failed`; `running` maps each
step still in flight to its fencing token and is emptied once the run stops.

`dt run recover` is the manual form of the startup sweep that `dt serve`,
`dt ui` and `dt daemon` run before accepting work. It takes over every
`running` run whose `lease_until` has passed (or is unset), bumps the fencing
token, clears the lease, sets `recovered=1` and appends a `run.recovered`
ledger step. A run whose next step is not idempotent and that already has an
`execution_started` entry becomes `failed` with a `needs_review:` error, because
the side effect may have happened; every other stale run becomes `paused` and
`dt resume` continues it from its checkpoint. A run with a live lease is left
alone and reported as `no stale runs`, and `--dry-run` lists what would change
without writing. `dt runs --stale` is the read-only view of the same selection,
and `GET /v1/runs?stale=1` plus `POST /v1/runs/<id>/recover` expose it over the
local API.

`dt receipt` projects a *finished* run's ledger into one deterministic document
(`version`, `run`, step `hash`/`payload_digest` rows, `chain_head`, `policy`,
`undo`, and a `digest` over the canonical body). Markdown is the default for
humans; `--json` emits the canonical machine form, and `--out PATH` writes the
same bytes to a file. It is read-only: no table is written, no migration runs,
and writing `--out` never changes run state. Unfinished runs (`pending_approval`,
`running`, ...) and unknown ids exit non-zero instead of producing a partial
receipt. The ledger remains authoritative: `dt ledger <id> --verify`.

`--verify` checks a receipt's **internal consistency**, not its authenticity.
The `digest` is an unkeyed SHA-256 over the canonical body, so anyone who edits
a field (including a `payload_digest`) and recomputes the digest produces a
receipt that still verifies. Concretely it recomputes the embedded `digest`,
every `prev_hash` link and `chain_head`; tampering that leaves those structures
inconsistent exits non-zero, prints `verified: false`, and names the first
broken step (`first broken step: <seq>`) when the break is a link. A tampered
`payload_digest` with a recomputed digest is indistinguishable from a genuine
one at this layer: the exported file carries no payload and no signature.

A decision has its own keyed receipt. `dt receipt <id> --approval-receipt`
emits a JSON document (`kind: approval-receipt`, the canonical approval, the
ledger checkpoint it was exported at, and an `hmac-sha256` `mac` over both,
keyed by a key derived from the device master key). `dt receipt --input FILE
--verify` detects that document by its `kind` and recomputes the MAC from the
file alone: no network, no database. Any edited byte — a changed approver, a
re-signed diff hash, a different checkpoint — exits non-zero with
`verified: false`, and a receipt exported from another device key is refused
by `key_id`. Unlike the run receipt's unkeyed `digest`, this MAC cannot be
recomputed without the key; it proves the decision was not edited after this
device signed it, not that the device is trustworthy.

Authenticity of the *run* receipt requires reconciliation against the live ledger:
`dt ledger <run-id> --verify` recomputes the append-only chain from `run_steps`
and reports `OK` or `TAMPERED`. With a run id, `dt receipt <id> --verify` runs
that same reconciliation in addition to the self-check, so a payload or hash
edited in the local database is reported at its `seq`. That check is only as
strong as the local database and its file permissions: it detects edits to the
ledger, not an attacker who rewrites both the ledger and the exported receipt,
and it says nothing about another machine's copy. There is no signing, keyed
digest, or remote attestation; do not present a receipt as tamper-proof.

Missing fields, a bad version, or unreadable JSON exit 1 with `error: …` and no
traceback. A broken link, a malformed `hash`, or a `chain_head` that no longer
matches the last step all report `first broken step: <seq>`. `--verify` cannot
be combined with `--out` or `--json` (it exits 1). `dt ledger <id> --verify`
keeps its old lines and exit codes; on a migrated database it also prints one
`checkpoints:` line (see below), which is additive.

## Merkle checkpoints and inclusion proofs

The linear chain stays the source of truth. On top of it the ledger keeps
**checkpoints**: the step hashes of a contiguous `seq` window are folded into a
Merkle root and stored in `ledger_checkpoints` (migration v19). A window closes
when the steps appended since the last checkpoint reach the interval, 256 by
default, and once more when a run completes, which folds the trailing partial
window. Rows written without `append_step`, or
appends that pass `checkpoint_every=None`, close no in-band window; `--checkpoint`
folds the missing ones explicitly. A leaf hash *is* the step's chain hash, and
both folding and proof verification recompute the body hash and refuse a row
whose body no longer matches its stored `hash`, so a checkpoint or proof can
never disagree with the chain about a step. Inner nodes hash the concatenated
hex digests of their children; a lone node is promoted, never duplicated.

```
dt ledger <run-id> --checkpoint [--checkpoint-every N]
dt ledger <run-id> --proof <seq> [--out proof.json]
dt ledger <run-id> --verify --proof proof.json
dt ledger <run-id> --anchor [--anchor-file PATH]
```

`--checkpoint` creates the missing windows and prints their `seq` range, root
prefix and whether they are signed; running it again on an unchanged run prints
`no new steps to checkpoint`. `--proof <seq>` writes the portable proof object
(`format: daythread.ledger.proof.v1`, `run_id`, `seq`, `leaf_hash`, `siblings`,
`root_hash`, `checkpoint_id`, `signature`) to stdout, or to `--out PATH`.

`--verify --proof PATH` verifies that file without trusting the exporter: it
recomputes the root from `leaf_hash` + `siblings`, then (when the local database
has it) checks that the named checkpoint exists, covers that `seq`, carries the
same root, that the step stored at that `seq` still hashes to exactly that leaf
(the body is recomputed, not just compared to its `hash` column), and that the
signature is valid. A proof for another run, another `seq`, a corrupt
sibling, or an unknown checkpoint fails closed; malformed JSON exits 1 with
`error: …`. The proof binds the leaf to its `seq` only when the verifying side
has the ledger rows; with the file and anchor alone it proves membership in the
checkpoint root, not the run's authorship.

Signatures are HMAC-SHA256 over the checkpoint digest with a device key taken
from `DAYTHREAD_LEDGER_KEY` (never printed or logged). Without the variable,
checkpoints are stored unsigned, `--verify` reports the latest checkpoint as
`unsigned`, and proofs still verify; a signature that *is* present but does not
match the key fails closed. `--anchor` writes `ledger-anchor.json` (mode 0600,
atomic replace) in the daythread home, or at `--anchor-file PATH`, listing
`checkpoint_id`/`root_hash`/`signature` with an HMAC over the whole file; it
requires the device key. One file holds one snapshot of the run or runs it was
written with: writing again replaces the previous file rather than merging, so
keep a copy per snapshot (or per run via `--anchor-file`) when older checkpoints
must stay anchored. `--verify --proof` picks up the anchor next to the home
when it exists and reports `anchored`, `unanchored`, `anchor-tampered` (fails
closed), `anchor-unverified` (no key on the verifying side) or
`anchor-mismatch` (an anchor entry with that checkpoint id and root does not
carry the proof's `run_id`, or its `seq` falls outside that entry's window -
fails closed).

`--verify` reports the chain result first, then `first bad step: seq N (hash:
expected …, actual …)` when localization found a break, then the checkpoint
count and latest root. It never repairs a chain and never writes on a read-only
path; `--json` adds `first_bad` and `checkpoints` to the existing object. The
old `dt ledger <id> --verify` lines and exit codes are unchanged; an intact
chain additionally prints one `checkpoints: N (latest seq a-b root … signed)`
line (or `checkpoints: none (linear chain only)` on a database below v19), so
scripts that compare complete output byte for byte must expect that line.


The Markdown form lists the full `hash` and `prev_hash` of every step (the JSON
form is authoritative for tooling) and includes an `## Approvals` section with
the real approver, decision and step time for runs that needed approval.

Undo recipes keep only non-content fields (`kind`, `path`, `table`, `id`, `ids`,
`target`, and the `connector`/`action` identifiers needed to execute a connector
recipe): `previous`/`fields` never leave the ledger, so prior file or row content
is not exported. Remaining values are redacted (`obs.redact()` sensitive keys)
and ids of `secret` / `health` facts are dropped, so a receipt does not carry
those references. When undo is available the Markdown form ends with the exact
`dt undo <id>` command; a run whose external writes are explicitly irreversible
says so instead of showing an empty recipe list.

`dt undo` verifies the run's hash chain before it applies anything: a tampered
ledger is refused with `ledger failed verification` and no undo step (in
particular no outbound connector call) is attempted. A run containing an
explicitly irreversible step (`message.send`, `mcp.call`, `shell.run`, or a
connector action with no declared recipe) is refused with `contains an
irreversible step`. `shell.run` is a fixed read-only allowlist (`echo`, `pwd`,
`ls`, `cat`, `head`, `tail`, `wc`, `date`, `whoami`) run with `shell=False` and
relative paths only, so that refusal is a conservative registry classification,
not a claim that the command wrote anything.

When a connector action declares an undo recipe, the run's step carries
`kind=connector.delete` plus exactly one target id, and `dt undo` deletes exactly
that one remote object. If the provider accepted the write but returned no event
id, the run fails closed at that step (`returned no id`), the external outcome is
uncertain so `resume` refuses it, and the receipt has no recipe. Clean up
manually: open the connected account's provider console (for example Google
Calendar) with write access, find the event by its title and start time, delete
it, then inspect `dt show <id>` / `dt ledger <id> --verify` and start a new run.

`undo` is one-shot: if any undo step fails the run is left `undo_failed` with
the original payloads and receipt intact, and further `dt undo` calls refuse it
because only completed runs can be undone. Inspect `dt show <id>` /
`dt ledger <id> --verify`, clean up the external object by hand if the provider
call took effect, and start a new run instead of retrying in place.

`resume` refuses a failed run when a non-idempotent step may have partially
executed (its idempotency state is `started` or `failed`). Verify the external
side effect first, inspect `dt show <id>` / `dt ledger <id> --verify`, and start
a new run if a retry is needed; the failed run stays as an audit record.

### Saga compensation (partial failures)

`undo` rolls back a run that finished; compensation rolls back a run that
failed halfway, so a three-step plan that dies at step 3 does not leave steps 1
and 2 applied. The failure policy is resolved when the plan is proposed and
stored on the run:

- `on_failure=compensate` (the default when every step can be undone): on
  failure the succeeded steps are compensated in reverse completion order.
- `on_failure=stop` (the default when the plan contains an irreversible step,
  declared on the step with `"irreversible": true` or by the tool registry):
  the failed run is left for a human.

An irreversible plan cannot opt into `compensate` by accident: `dt plan` with
`--on-failure compensate` exits non-zero unless `--allow-irreversible` is also
passed, and the opt-in is recorded on the run. A step declares its own recovery
recipe with `"compensate": {"kind": ...}`; otherwise the recorded `undo` recipe
is used, and a read-only step needs no compensation. The compensated steps are
written to the ledger as `compensation.started` / `compensation.succeeded` and
indexed in the `compensations` table (migration v32); the run closes as
`compensated`. A rollback that had to skip a step (an `irreversible` one) says
so where the run is read: `dt show` prints `compensation: INCOMPLETE` with each
skipped step and its reason, and `GET /v1/runs/{id}` carries the same list under
`compensation.skipped` (`#381`). The state name alone never claims more than it
did.

Every step's `compensate` recipe and `irreversible` marker are shown where the
decision is made: the approval diff (`/ui/approvals`), the `dt plan` preview and
`dt show`. A step is irreversible when it says so or when its tool is
(`message.send`, `mcp.call`, `shell.run`), and each of those surfaces resolves
the marker through the tool registry rather than the stored flag. The approval
diff also prints `on_failure=` beside the recipe, so an approver is told whether
it fires by itself. A recipe is an action of its own, so the policy and taint
gate decide it too, and a recipe that targets a file, row or fact the step did
not produce - or rewrites the step's own file with different `previous`
content, or a row with different `fields` - is refused by the automatic path
(`compensation.denied`, reason `outside_step`). The gate normalises both
spellings the way POSIX resolves them and the write runs on that same canonical
value, so a recipe's `./notes//one.md` is the handler's `notes/one.md`; a
backslash, or a leading or trailing space, is part of the file name, so such a
recipe names a different file and is refused. `dt compensate <id>
--allow-recipe` approves a foreign recipe and the ledger records
`compensation.approved` with the actor only after the policy gate admits it; a
policy `deny` stays refused even with the flag.

Safe mode and the freeze are checked before any reverse write, in compensation
and in `dt undo`, and `--allow-recipe` does not override them: the run closes
`compensation_failed` with a `compensation.denied` reason of `controls` and is
retryable once the switch is released.

Migration v32 bumps the schema version, so reverting the code alone cannot open
a v32 store with an older binary. v32 is marked destructive: migrating a
pre-v32 store writes a pre-migration snapshot under `backups/`, and the revert
path is to restore that snapshot first.

```bash
dt compensate <id>                     # manual compensation, e.g. after a stop
dt compensate <id> --allow-external    # approve an external compensation
dt compensate <id> --allow-recipe      # approve a recipe the gate refused
```

`dt compensate` works on a `failed`, `compensated` or `compensation_failed` run
and resumes where a previous attempt stopped: a step with a terminal
compensation record is not applied twice, and `compensation.started` without a
terminal row is retried, so recipes must be idempotent (file restores and local
row deletes are). Five outcomes need a human and close the run as
`compensation_failed`:

- a succeeded step with no `compensate` and no `undo` recipe is recorded as
  `compensation.not_compensable` and nothing is compensated;
- a compensation that raises stops at that step (`compensation.failed`,
  `dt show <id>` names it); earlier steps stay applied and are not compensated
  blindly;
- an external recipe (`connector.*`, `mcp.*`) is refused as
  `compensation.denied` by the automatic path, because the compensation is
  itself an external action. Run `dt compensate <id> --allow-external` to
  approve it; the ledger records `compensation.approved` with the actor.
- a local recipe the gate refuses - a policy `ask`, an untrusted run, or a
  target the step did not produce - is `compensation.denied` with that reason
  (`policy_asks`, `untrusted_run`, `outside_step`). `--allow-recipe` is the
  consent and is recorded the same way; `policy_denied` is not overridable.
- safe mode or a freeze is active: the reverse writes are refused with
  `compensation.denied` reason `controls`, nothing is compensated, and the run
  can be retried with `dt compensate <id>` once the switch is released.

A step that is irreversible (`message.send`, `mcp.call`, `shell.run`, a
connector action without a recipe) is skipped with `compensation.skipped`
reason `irreversible`: its effect stands, and `run.compensated` lists it in
`skipped` so the result does not pretend otherwise. A run that failed before
any step ran keeps its `failed` state - it has nothing to roll back.

## Budgets and the cost ledger

```bash
dt budget show --run <id> [--json]     # limits, usage, remaining for one run
dt budget show --day [--json]          # today's aggregate (UTC day window)
dt budget set --run max_tokens=1000 [--day max_tool_calls=500] [--json]
```

The envelope has two scopes. The **run** scope is spent by one run; the **day**
scope is the sum of every `cost_ledger` row in the current UTC day. Both exist
for the same dimensions: `tokens`, `cost_usd`, `tool_calls`, `egress_bytes`,
`steps`, and `seconds` (plus `retries`, which the runner does not charge yet).

Limits live in `settings` as `budget.run.<dimension>` /
`budget.day.<dimension>`. The older `budget.max_steps`, `budget.max_seconds`,
and `budget.max_retries` keys still work and are read as run limits, so an
existing `settings` row keeps its meaning after the upgrade.

Enforcement is predictive, before the step runs: the runtime compares
`used + worst-case estimate` with the limit and stops **before** exceeding it
rather than discovering the overrun afterwards. The `seconds` dimension is also
enforced inside the step: the runner caps the step's own timeout (and each
retry's) at the smaller of its configured timeout and the time left in the
tightest envelope. An isolated tool (the subprocess tools, `shell.run`
included) is killed at that cap, so it stops within the kill overhead. An
in-process tool is stopped at the cap only where the cap can be a signal: the
runtime runs on the main thread in the CLI, and a server request runs it on a
worker thread where a process-wide alarm is not safe, so there the timeout is
not enforced and the step can run to its own duration. That excess is measured
and charged against the same envelope, and the next step is refused. The bound
is the cap plus the measured excess of the step that crossed it, not a hard
ceiling: serially one step can be in flight past the cap. In a parallel wave the
launch guard reserves the worst case of the already-launched steps for the
dimensions `charge_step` bills at commit time (`tool_calls`, `egress_bytes`,
`seconds`). Only priced steps reserve: a tool with no `TOOL_ESTIMATES` row is
guessed at the unknown-tool placeholder, and reserving that guess once per
outstanding step would refuse a parallel run that the same steps serially
complete (`#361`). The unknown step is still measured into the ledger when it
finishes, and the next launch is refused on the measured total. `tokens` and `cost_usd` are charged by the model gateway while the
step runs, so there is no launch-time estimate for them and a worst-case
reservation would refuse a second launch that serial execution allows. The
guard sizes the wave from the largest per-step token/cost charge the run has
already recorded: the remaining headroom divided by that charge, and never less
than one step. A run that sets its own `max_tokens`/`max_cost_usd` starts one
step at a time until that first measurement exists, so its first wave cannot
pass the cap by more than one step and later waves cannot pass it by more than
the spend of the steps already in flight when the cap is crossed. A run that
keeps the workspace default caps keeps the full parallel width; when its first
wave is model steps, that wave can still overshoot by the in-flight steps'
actual spend, and the width narrows from the next wave on. The estimate comes from the
tool's declared cost (`TOOL_ESTIMATES`) plus the model rate card; an unknown
tool has no declared cost and is estimated high, which makes the proposal pause
at the approval gate instead of silently overspending.
`budgets.estimate_model` reports `requires_confirmation` for a model without a
rate.

Charges are measured, not claimed by the tool: the runtime counts one tool call,
one step, and the wall-clock seconds around the step, including when the step
raises or times out (a retried step is charged once, not per attempt); a model
call attributes `tokens` and `cost_usd` through its `run_id`/`step_id`
arguments, so `tokens` and `cost_usd` are measured to the token and the rate
card's price. `egress_bytes` is the value a tool reports in its result as
`data["bytes_out"]`, and otherwise the `TOOL_ESTIMATES` figure for the tool,
recorded as an estimate rather than a measurement. `cost_ledger` is append-only
and each row carries that `estimated` flag, so `dt budget show` reports both
`measured` and `estimated` totals per dimension -- the text table has
`MEASURED` and `ESTIMATED` columns and `--json` has `measured`/`estimated`
maps -- and an operator can tell what a tool actually sent from what the table
guessed. The `day` scope splits its total over the same UTC window it sums, so
`measured` plus `estimated` equals `used` there too, and caps still count both.
`runs.budget_state` keeps a high-water mark of what the run has already spent,
so resuming a run or truncating the ledger cannot reset its budget. Reaching a
limit fails the run with `budget_exceeded:<dimension>`, writes an audited
`budget.exceeded` event, and increments `budget.exceeded.<dimension>`. Both
`seconds` branches report that way and stay distinguishable: a pre-step estimate
denial refuses the step before it runs and records once, leaving the run's ledger
empty, while an in-step cap kill stops a step that had already started, names
the allowance and the elapsed time in the audit detail and in the run error, and
still charges that step's wall clock. A plain step timeout with no cap in play
stays a `TimeoutError` and records no budget event.

## Standing consent

```bash
dt consent list [--active] [--json]
dt consent grant --action message.send --resource maya@example.com \
                 --expires-in 7d [--connector local] [--principal user] \
                 [--device laptop] [--scopes send] [--note "deck review"] \
                 [--allow-wildcard] [--allow-destructive]
dt consent revoke <id> [--json]
```

A standing consent narrows the approval gate; it never widens it. It only turns
an `ask` decision into `allow` for its own connector, action, and resource, so a
`deny` rule always wins and the run is refused. A grant has one connector, one
action, one resource pattern, an expiry, and the scopes it was approved for;
`dt consent list` shows `active`, `revoked`, `expired`, or `invalidated` (the
grant was made under a different policy version and must be re-approved).

Patterns are glob-only (`fnmatch`): `notes/*` is fine, `*` is refused, and a
wildcard needs `--allow-wildcard`; regex shapes (`(a|b)`, `\d+`, `^start$`) and
URLs/paths where the tool expects an email, name, or relative path are refused.
A destructive tool (`shell.run`) needs `--allow-destructive`, which is an
explicit second decision, not a default. Device-bound grants only match when
`device.id` is listed in `consent.trusted_devices`, so a copied database cannot
reuse a laptop's grant.

Revocation is immediate: `dt consent revoke` writes `revoked_at` and the next
matching step asks again. Revoked and expired rows are retained for the audit
record and can never be resurrected by replaying the same id. If the lookup
itself fails (for example the consent table is unreadable), the gate **fails
closed** (`ask`), rather than assuming consent. `dt approve <id> --standing
'<json>'` grants and approves in one transaction: either the run is approved
and the grant exists, or nothing is written and the run stays
`pending_approval`.

## Operational controls (flags, freeze, safe mode)

```bash
dt flags list [--json]
dt flags set <name> on|off [--actor user] [--scope <label>] [--json]
dt flags reset <name> [--actor user] [--json]
dt freeze [--scope external|proactivity|sync|all] --reason "..." [--actor user]
dt unfreeze [--scope external|proactivity|sync|all] [--actor user]
dt safe-mode on [--actor user]
dt safe-mode off --yes [--actor user]
dt controls [--json]
```

Three durable controls, one table pair (`flags`, `freezes`) and one setting
(`safe_mode`), all read by the runtime gate rather than by scattered config
reads. Every transition writes one `audit` row naming the actor and the old and
new value; `dt controls` prints the state the gate sees.

**Flags** are staged rollout switches. The documented defaults are `policy_v2`,
`crdt_sync`, `bandit_proactivity`, and `local_model`, all **off** until their
owning issue lands. An unknown flag evaluates to its default, so a typo cannot
gate a feature on, and a missing `flags` table (an older schema) also reads as
off instead of raising. `dt flags reset` drops the row and returns to the
default; `set` accepts any name, and the row records who changed it.

**Freeze** is the kill switch. `external` denies outbound steps (connector
calls, MCP calls, webhook ingest) and cannot be lifted by an approval or a
standing consent; `proactivity` silences proactive delivery and leaves the
candidates `new` so they are offered again after the clear; `sync` refuses push
and pull; `all` covers every scope. A freeze is durable across restarts, needs a
non-empty `--reason`, and is reported by `/v1/health`, `/metrics`, and
`dt controls`. Clearing is per scope (`dt unfreeze --scope sync`) or all at
once; the cleared row is kept for the audit record.

**Auto-freeze** closes `external` without a human at the keyboard when one of
three triggers crosses its documented threshold.

- `breaker_storm` counts the durable `breaker.opened` audit rows over a window.
- `auth_failure` counts rejected credentials: a wrong bearer token on any
  `/v1/*` route (target `api`, reason `unauthorized`) or a delivery whose
  signature does not verify (target `webhook:<source>`, reason
  `invalid_signature`). The row never carries the presented token or secret.
  Rejections inside the same second on the same surface collapse into the row
  already written for that second, so a credential spray cannot grow the
  append-only audit chain one row per attempt. A durable per-second
  `control_counters` row records every attempt in the same transaction, and the
  trigger sums that counter over the window, so a burst of many rejected
  credentials in one second still reaches the threshold.
- `ledger_tamper` counts `ops.ledger_tamper` rows, written the first time
  `verify_run_detailed()` localizes a step whose body no longer matches its
  stored `hash` (target `run:<id>`, detail `first_bad_seq`, `expected`,
  `actual`). Verifying the same damaged run again is the same detection and adds
  no row; a detection on another run is a new one.

Reaching a threshold inserts one `freezes` row (reason
`auto_freeze:<trigger>`), writes one `ops.auto_freeze` audit row with actor
`system` and the observed count, and queues one `auto_freeze` notification.
While any freeze is active the engine writes nothing further, so a repeating
storm stays frozen and does not notify again; only a human `dt unfreeze` clears
it, and the next crossing is a new episode. The documented defaults are
`breaker_storm` 3 / 300 s, `auth_failure` 5 / 300 s and `ledger_tamper` 1 /
300 s, overridable with the settings `controls.auto_freeze.<trigger>.threshold`
and `controls.auto_freeze.<trigger>.window_seconds` (a missing, unparseable, or
non-positive value falls back to the documented default). A fault reading the
freeze store is not swallowed: the operation that fed the counter is refused
instead, and the runtime gate keeps denying through the usual fail-closed read.

An automatic freeze is visible as its own state, not just as a generic freeze:
`/v1/health` `controls.auto_freeze` carries `armed` (the documented
`threshold`/`window_seconds` pair and the observed count in the window for every
wired trigger) and `last` (`trigger`, `observed`, `threshold`, `window_seconds`,
`freeze_id`, `created_at`, `active`) — `last` is `null` before the first
episode and stays after `dt unfreeze` with `active: false`. `/metrics` exports
`daythread_auto_freeze_total{trigger=...}` (one per recorded episode, monotonic)
and `daythread_auto_freeze_active{trigger=...}` (1 only while that freeze is
active), plus `daythread_flag{name=...}` for every documented flag. The UI banner
says `External actions frozen automatically: breaker storm (N openings in W s).`
instead of the raw `auto_freeze:breaker_storm` token; a manual freeze keeps
`Frozen (<scope>): <reason>`. Both label sets are fixed by code
(`FLAG_DEFAULTS`, `AUTO_FREEZE_TRIGGERS`), never taken from settings or rows. An
unreadable controls store keeps the fail-closed status (`safe_mode: true` plus
`error`) and reports `auto_freeze: {"armed": [], "last": null}`; `/metrics` and
the banner still render that state and never raise.

**Safe mode** is local-only: it forces `model.egress=local_only` and refuses
connector calls, MCP calls, webhook ingest, and sync push/pull before any
lookup, so a tool or connector cannot talk its way past it. It also exposes
only read-only tools: every `write`, `external`, or `destructive` step is
refused with `PolicyDeniedError` before it runs, so `note.write`, `task.create`
and `memory.remember` cannot leave local state behind. The same launch check
runs serially and in the parallel executor, so a plan approved before safe mode
was entered is stopped before any step is submitted. The gateway forces
`local_only` at `config()` time even if `model.egress=allow` was stored later,
and an unreadable controls store fails closed to `local_only`; a stored setting
can never widen the mode. Entering records the previous egress value and leaving
restores it; `off` requires `--yes` because it re-opens the network boundary.
Both transitions are audited and the state is visible in `/v1/health`,
`/metrics`, and the UI banner.

## Policy documents

`dt policy` reads and writes the risk gate; the document face is a versioned JSON
file that `lint` validates without applying it.

```bash
dt policy lint policy.json          # human-readable
dt --json policy lint policy.json   # {"ok": true, "rule_count": 2, "version": 1}
dt policy lint -                    # read the document from stdin
```

A document is `{"version": 1, "rules": [...]}`; each rule is `id`, `decision`
(`allow` / `ask` / `deny`), `match` (dimension → glob), `priority`, `enabled`,
`reason`, and `version` (per-rule `version` is accepted only as `1` today). Lint checks the
shape and every rule, and names the offending field:

```bash
$ dt policy lint bad.json
error: document.rules[1].match.undeclared: unknown match dimension (expected one of principal, capability, tool, risk, resource, taint, source, recipient_domain, url_host, repo, time_window, budget_state)
```

`match` dimensions are the closed set in `daythread/policy.py` (`MATCH_DIMENSIONS`).
Patterns are **globs**, not regular expressions (`*`, `?`, `[abc]`, `[!abc]`), so a
pattern carrying characters glob gives no meaning to is refused rather than matched
literally, because the author of `^api\.example\.com$` means a regex:

```bash
$ dt policy lint regex.json
error: document.rules[0].match.url_host: regex-looking pattern '^api\\.example\\.com$'; policy patterns are globs (*, ?, [abc]) and '^', '$', '\\' are matched literally
```

Duplicate rule ids are refused too (`document.rules[1].id: duplicate rule id ...`).
Lint writes no policy state: no policy file, setting, table or run, but it still
opens the database like every command, so a fresh `--home` gets the empty
database every command creates, and a document that lints clean is **not
active** — activation is `dt policy import`. Exit codes: `0` valid, `1` invalid
(or unreadable).

### Explaining a decision

```bash
dt policy explain --tool message.send
dt policy explain --tool connector.call --args '{"taint": "untrusted"}'
dt --json policy explain --tool message.send --principal agent
```

`explain` evaluates the tool's declared capability and risk against the exact
rules the gate would use — the active policy version when there is one, the
compiled `legacy.<risk>` settings otherwise — and prints the match chain in
precedence order with the winning rule marked `<- selected`; the verdict is
deny-first, so a deny wins even when a more specific allow matched first.

`--args` must be a JSON object. Keys naming a policy context dimension (`taint`,
`source`, `recipient_domain`, `url_host`, `repo`, `time_window`, `budget_state`)
feed the request; the object is printed with secret-shaped keys (`token`,
`secret`, `password`, `authorization`, `api_key`, `cookie`, nested too) replaced
by `[REDACTED]`. `--risk` and `--principal` override the registry.

`--json` returns `request`, `args`, `policy_version`, `source`, the ordered
`chain` (`rule_id`, `decision`, `specificity`, `priority`, `reason`, `selected`)
and the winning `rule_id`, `decision`, `reason`; a legacy install reports
`policy_version: null`. Exit codes: `0` explained, `2` malformed invocation
(unknown tool, `--args` not a JSON object or a non-string context value), `1`
when the active policy cannot be read — rules the gate would not use are never
explained.

### Exporting and importing

```bash
dt policy export --out policy.json
dt policy import policy.json
dt policy import -            # read from stdin
```

`export` writes the active document as versioned JSON (activation `version`,
`digest` of its canonical bytes, `rule_count`, `document`) atomically: a
temporary file is renamed over the target. A settings-only install has no active
version and is refused (exit `1`, nothing written).

`import` accepts that export or a bare `{"version": 1, "rules": [...]}` document
and validates before touching state: an unreadable path, invalid JSON or a
non-string context value is exit `2` and activates nothing; an unknown match
dimension, a malformed rule, an unknown export field or a `digest` that does not
match is exit `1` and the active version is unchanged. Activation is one
transaction, so a document is fully active or not at all. Importing the active
document is a successful no-op (`policy document already active: version N (no
change)`), so the history does not fork; bytes already stored under an older
version re-activate that version instead of duplicating it.

## Connectors and skills

```bash
dt connector list | auth <id> | revoke <id> | connect <id> | disconnect <id>
dt connector sync <id> [--reset] | state <id> | reset <id>
dt connector token status [<id>] [--json]
dt connector call <id> <action> --arg k=v
dt connector items <id>
dt connector validate <path> [--json]
dt skill list | show <id> | install <file> | run <id> | uninstall <id>
```

`dt connector validate <path> [--json]` checks a manifest against connector schema v1
without executing it (`--json` also works as the global flag before `connector`):
exit `0` prints the schema version and the canonical digest
(sha256 of the parsed object, so key order and indentation do not change it),
exit `1` prints `<path>: <json path>: expected <shape>`. An unknown key at any
level, an unimplemented schema directive, a manifest over 256 KiB, a byte-order
mark and a non-object root are all refused; validation opens no database and no
socket. Every manifest the built-in registry generates validates against the
same schema. See `docs/CONNECTOR-SDK.md`.

### Local connectors (no OAuth)

`local.rss` reads one RSS 2.0 or Atom file and `local.maildir` reads a Maildir
folder (`cur/`, `new/`). Both are read-only, open no socket, and store items
only after `connect`.

```bash
dt config set connector.local.rss.path "/absolute/path/feed.xml"
dt connector connect local.rss && dt connector sync local.rss
dt config set connector.local.maildir.path "/absolute/path/Maildir"
dt connector connect local.maildir && dt connector sync local.maildir
dt connector call local.maildir list_messages
```

The path must be absolute. A symlink, a special file, a Maildir without
`cur/` or `new/`, or an oversized feed/message is refused typed. `local.maildir`
stores headers, the first inline `text/plain` body, and attachment
name/type/size — never the attachment bytes — and skips one unreadable or
oversize message instead of failing the whole folder.

### Local weather cache (no OAuth)

`local.weather` reads one JSON forecast file and never calls a network or looks
up a location. The file carries the location and a bounded list of days:

```json
{"location": "Hangzhou",
 "forecast": [{"date": "2026-12-08", "high_c": 12.0, "low_c": 4.0,
               "condition": "Cloudy", "precip_mm": 0.0}]}
```

`date` must be `YYYY-MM-DD`, `high_c`/`low_c` must be finite numbers, and
`condition` and `precip_mm` are optional. The file is capped at 256 KiB. Days
before today are dropped, the rest are sorted by date, and at most 14 are
stored. The connector is a mirror: a changed day is refreshed and a day that
left the file drops its stored row. A malformed day (including `NaN` or
`Infinity`) is skipped; a non-object root, a missing location, or a non-list
forecast is a typed refusal.

```bash
dt config set connector.local.weather.path "/absolute/path/forecast.json"
dt connector connect local.weather
dt connector sync local.weather
dt connector call local.weather list_forecast
```

### Local Git history (no OAuth)

`local.git` reads the last 100 commits of one local working tree with a fixed
`git log` argv. It runs in a sanitized environment (`GIT_CONFIG_NOSYSTEM=1`,
`GIT_CONFIG_GLOBAL=/dev/null`, no pager, no prompts, no optional locks), with a
ten-second timeout; it never pushes, fetches, or runs a hook.

```bash
dt config set connector.local.git.path "/absolute/path/repo"
dt connector connect local.git
dt connector sync local.git
dt connector call local.git list_commits
```

`connect` requires a real directory with a `.git` directory or gitfile; a
symlinked root or symlinked `.git` is refused, and the shape is re-checked at
sync time. A gitfile is accepted as-is: its `gitdir:` target defines the
boundary, which is normal for a worktree or a submodule. Each item carries the
full sha, short sha, author, subject, and the author date in UTC.

This adapter is an append-only history mirror, not a reconciling one: a
rewritten history (amend, rebase, force-push) leaves the rows for commits that
no longer exist, because the window (`-n 100`) cannot prove the whole history
was seen. A malformed record is skipped rather than failing the pass.
### GitHub notifications paging

`github.notifications` reads the unread queue, following GitHub's `Link:
<...>; rel="next"` header up to `GITHUB_MAX_PAGES` (3) pages. A short page, or a
full page whose headers carry no `rel="next"` (the last page names only
`prev`/`first`), completes the pass and lets the caller delete rows GitHub no
longer lists. A full page at the cap, or an advertised next link on any host
other than `api.github.com`, leaves the pass incomplete so the extra threads are
read on the next sync instead of being deleted now. Each page spends its own
governor slot.

### OAuth token status

`dt connector token status [<id>] [--json]` answers four questions without ever
printing the token: is the provider configured, does the connector hold a token,
is it expired, and when did it last refresh. One entry is printed per OAuth
connector when `<id>` is omitted; a single id prints one entry and exits
non-zero when that connector has no token. Scopes are the sorted set the token
was granted (falling back to the connector's required scopes);
`disconnected_reason` carries the stored sync error when the row is not
connected.

`token_version` increments on every grant and refresh, so a refresh can be told
apart from the grant it replaced; `last_refresh_at` is the refresh (or grant)
time. `--json` carries the same number under both `token_version` and `version`,
so a reader of either name sees one value. An unknown id, or a connector that is
not OAuth, is `validation_error` and exits `1`, like every other CLI failure —
`code:` on stderr carries the machine name.

Every grant, refresh and revoke appends an `oauth.grant` / `oauth.refresh` /
`oauth.revoke` audit row naming the connector, outcome, token version, granted
scope count and a request id. Provider errors are redacted at the formatting
boundary: token-shaped runs and `access_token=`, `refresh_token=`,
`client_secret=`, `code=` become `<redacted:kind>` before the text reaches an
exception or the audit chain.

### Connector sync state (Feishu/Lark tasks)

`feishu.tasks` keeps its place between passes in three state keys, shown by
`dt connector state feishu.tasks`:

- `task_sync_token` - the steady-state watermark: the newest stored task's
  provider `updated_at` at the provider's own precision, with the task `guid` as
  a tiebreak (falling back to `completed_at`, then `created_at`, when a task has
  no `updated_at`). Rows strictly older than it are the drain's work.
- `task_sync_page` - the page the next listing continues from, when a pass was
  cut inside a page or stopped at the page cap.
- `task_sync_floor` - the row the last pass stopped on, as its provider stamp:
  the next pass drains the rows after it in provider order instead of skipping
  them.

The sync result's `cap_hit` (also the parenthetical in `dt connector sync`) means
rows really were left for the next sync; a pass that stored nothing promises no
more. A malformed page, or a page with no next-page token, leaves the watermark,
the page and the floor untouched.

Retention (`dt maintenance prune`) never deletes a stored task whose
`provider_ts` equals the watermark's stamp: that row is what the next pass
compares against, so it survives until the watermark moves past it. The same
tasks are stored with `provider_ts` in their `connector_items` payload, which is
how retention recognises them.

`dt connector reset <id>` clears the whole stored sync state of the connector -
watermark, page and floor - and `dt connector sync <id> --reset` does the same
before syncing.

`dt connector call` is registered as an external tool whose spec-level fallback
is `irreversible`: only actions that declare a per-action undo recipe (today
`google.calendar create_event`) produce an executable `connector.delete` recipe
and can be undone. Every other write action is marked irreversible in its step
payload with a reason (visible as `irreversible_reason` in `dt show <id> --json`).
A connector handler without an `actions` metadata entry fails closed at
registration and again at call time, before the handler runs. `provides_undo`
is a registry declaration, not a runtime promise: if such a handler ever returns
no recipe, `dt undo` refuses the run before executing any recipe and the receipt
reports undo as unavailable.

## Proactivity, scheduler, webhooks

```bash
dt signal add|list
dt proactive [--deliver] | candidate list | feedback <id> accept|ignore|mute
dt proactive report [--week current|last|YYYY-Www] [--timezone IANA] [--format text|json|markdown] [--no-deliver]
dt commitment create|add <description> [--counterparty C] [--due ISO]
                 [--direction outbound|inbound] [--sensitivity normal|sensitive|secret|health]
dt commitment list [--status S] | confirm <id> [--due ISO] | snooze <id> --until ISO
dt commitment drop <id> | complete|done <id> --evidence ID [--source user|connector]
dt commitment followup <id>
dt tick [--job morning|evening|maintenance] | daemon [--interval 60]
dt notifications [--limit N] | scheduler list
dt notifications send <id> [--adapter auto|macos|linux|command] [--command PATH] [--preview] [--json]
dt notifications flush [--limit N] [--adapter ...] [--command PATH] [--preview] [--json]
dt webhook secret set|rm <source> | webhook sign <source> --payload JSON | webhook events
dt webhook sub add <source> [--provider generic|microsoft|google|feishu] [--secret S] [--events E] [--expires D] [--renew-mode manual|auto]
dt webhook sub ls [--active] [--expiring-days N] | show|rotate|pause|resume|rm <source>
dt webhook dlq [--limit N] [--status failed|replayed]
dt webhook replay [<dlq-id>] [--all-failed] --body-file <path> --signature <sig>
dt webhook renew <source> [--days N]
```

`dt brief` composes `highlights`, `schedule`, `tasks`, `needs_attention` and
`suggested_actions` with a citation for every item. `--length` only truncates
those sections; it never changes the underlying selection. A model may add one
framing sentence, but an ungrounded or timed-out response is rejected and the
brief is marked degraded (`fallback_reason`) instead of hiding the fallback.
`--deliver` writes `outbox/notifications.jsonl` once per `(kind, local_date)`;
a failed write leaves the brief `undelivered` and its notification `queued` for
retry.

`dt notifications send <id>` and `dt notifications flush` are the native
transport: `osascript` (macOS), `notify-send` (Linux), or `--adapter command
--command PATH`, which receives `title` and `body` as two argv elements and
never a shell. The default body is generic ("Your morning brief is ready.");
the stored brief reaches the OS only with `--preview`, so a lock screen does
not leak it. `attempts` and redacted `last_error` are persisted, and `ack_at` is when the
adapter accepted. A row is claimed (`sending`, with a `claimed_at` lease) before
the adapter runs, so two shells cannot deliver it twice; a dead process's claim
is taken over after ten minutes. A third failure moves the row to
`dead_letter`, which is terminal: create a new notification after fixing the
adapter. A timeout stores the timeout, not the argv, so `--preview` text never
reaches `last_error`. `send` exits 1 on a failed delivery, `flush` if any row
failed. `GET /v1/today` exposes the same sections and citations while keeping
the legacy top-level fields.

`dt proactive report` builds the weekly transparency digest from the
`candidates`, `feedback` and `budgets` tables (not from render-time fixtures).
It reports delivery counts per kind, accept/ignore/mute, deferred candidates,
budget utilization, interrupts, emergency-lane approvals, false positives and
a one-way hash of muted topics. `proactivity.report.optout=1` suppresses the
digest, an absent source table marks the report `incomplete` instead of a
zero week, and `checksum` covers the timezone and counts. `dt commitment`
keeps a proposal untracked until `confirm`; `scan_due` only enqueues a
candidate, never a send. Due dates and snoozes are compared as instants, so a
`+08:00` due date fires at the same moment as its UTC spelling; `secret` and
`health` commitments never become candidates. A follow-up is proposed through
`message.send` and stays `pending_approval` until a human approves the run, and
the approved run must be the one proposed for that commitment. Completion needs
evidence; `--source connector` (or a `connector:` evidence id) sends an active
commitment to `needs_review` instead of silently closing it.

`dt webhook sub` manages the subscription records behind `POST /v1/webhooks/{source}`.
`--events` takes a comma separated event list stored for the provider (not
enforced locally); `--expires` takes an ISO date kept as a renewal reminder (not
enforced locally), and `dt doctor` reports it as advisory (`renewal-due<=Nd`).
Neither flag changes what the ingestion endpoint accepts. A `source` that starts
with `subscriptions` or `dlq` (case-insensitive) is reserved for the management
API and is rejected at create with a validation error.

`dt webhook dlq` lists rejected deliveries. The queue keeps only a redacted
diagnostic copy and digests, so `dt webhook replay <dlq-id> --body-file <path>
--signature <sig>` requires the original body and signature again, checks the
body hash and signature digest against the row, re-verifies with the source
secret, and only then dispatches. Without that material (or for a row it does
not match) replay prints `refused payload_not_retained`, `body_hash_mismatch`,
or `invalid_signature` and dispatches nothing; `--all-failed` applies the same
refusal per row. An unverified row is deduped by its server-generated DLQ id,
never by a body field. Every attempt and refusal is audited.
`dt webhook renew <source>` extends the stored expiry after a user consent step;
it never calls a provider API. `--renew-mode auto` records consent to local
renewal for a `generic` source; other providers stay `renew_required` with
`renew_error` set and the maintenance tick queues one reminder.

## Sync, relay, backup

```bash
dt sync export|import|verify|push|pull|devices [--passphrase-env ENV]
dt sync push --relay URL --device ID [--since auto|VECTOR] [--full]
dt sync pull --relay URL --device ID [--full]
dt sync push --if-match ETAG [--on-conflict fail|pull]
dt sync status [--json]
dt sync conflicts [--all] [--json] [--include-sensitive] [--show-payload]
dt sync conflicts resolve <id> --mode keep_local|keep_remote
                    --expected-local-version N [--note TEXT]
                    [--include-sensitive] [--json]
dt relay serve [--port 8788] [--certfile cert --keyfile key] [--devices FILE]
dt relay devices add|list|remove [--file PATH]
dt backup [--out DIR] [--passphrase-env DAYTHREAD_BACKUP_PASSPHRASE]
dt restore <file> [--verify] [--replace] [--trust]
```

`push` and `pull` exchange `daythread.sync.v2` bundles: a plaintext header
(device id, op count, checksum) around an encrypted payload of ops, so the relay
never sees per-table volume. The relay still sees only an opaque blob, and `--if-match`/`--on-conflict`
keep working unchanged.

`--since auto` (the default for `push`) resumes from the cursor of the relay
slot being written, so a retried push uploads only what the last successful one
did not. `--since '{"facts": 12}'` starts after that vector instead. It is a
push option: `dt sync pull --since` exits non-zero with a repair hint instead of
being accepted and ignored. `pull` keeps a cursor per peer device and per table,
because two devices have independent version counters; `--full` ignores both
cursors and re-reads the whole bundle, skipping ops this database already
reflected so only newer ops are applied.

`sync status` prints per-table version and op count, the push cursor, the number
of known devices, applied ops and unresolved conflicts. `sync conflicts` lists
the ops that arrived with a `base_version` that does not match local state; they
are recorded and skipped, never overwritten by arrival order. `sync status --json`
is stable for scripts and `doctor`/metrics probes.

One `sync conflicts` row shows both sides: `local` carries the live row's stored
columns, `remote.changed` the fields the peer's op carries, and
`remote.device_id`/`remote.version` who wrote it. Values are reported as stored,
so a `facts` row shows its JSON-encoded `object` (`"kept by A"`, quotes
included); `dt fact show` and `memory.get_fact` print the decoded value. A row
whose `sensitivity` is `pii`, `health` or `secret` renders `local`/`remote` as
`locked` until `--include-sensitive`; `--show-payload` adds the raw recorded
peer payload under the same rule. A `reason = "erased"` row never renders bytes
— only `withheld (entity erased)` — and is listed only by `--all`.

`dt sync conflicts resolve <id> --mode keep_local|keep_remote
--expected-local-version N` picks a side. `keep_local` re-records the local row
as a new op so the peer converges on it; when that row is a soft-deleted `facts`
row, the op is a **delete** with `base_version = local_version`, so a peer
without the row applies the tombstone. `keep_remote` applies the fields the peer
op carries over the local row and records the result; on a deleted row it is
refused with `409 sync_conflict_tombstoned` and writes nothing. `--expected-local-version`
is the `local_version` the listing showed: if the entity moved since, the command
exits non-zero (`409 sync_conflict_stale`) and writes nothing. A
`pii`/`health`/`secret` row needs `--include-sensitive` (`403
sync_conflict_locked`); a row whose entity was erased is refused with `409
sync_conflict_gone` even when `--all` lists it; `keep_remote` on a soft-deleted
row is refused with `409 sync_conflict_tombstoned`; a `--note` over 500
characters is a validation error. The choice is written once: `resolved_at` on the row, one
`sync.conflict.resolved` audit row naming the id, and a `resolution` object
(`mode`, `by`, `at`, `note`, `losing_payload_hash` — the peer payload hash for
`keep_local`, the superseded local op's payload hash for `keep_remote`) that
`sync conflicts --all` and the API keep readable. That payload hash identifies
the losing bytes without copying them. This plane resolves an op collision; it
does not merge two rival rows field by field, and it is a separate record from
the fact clusters `dt fact conflicts` lists. Full contract in
[SYNC.md](SYNC.md#resolving-a-recorded-divergence).

Full contract — table split, tombstones, checks, conflict rules, the deferred
compaction, and the undo recipe — is in [SYNC.md](SYNC.md).

## MCP and HTTP

```bash
dt mcp add|list|remove|tools|call|serve
dt serve [--host 127.0.0.1] [--port 8765] [--certfile cert --keyfile key]
dt ui [--port 8765] [--no-browser] [--embed-token]
```

`dt ui` serves the loopback dashboard. It does **not** embed the API bearer
token by default (`api.ui_embed_token=0`), because any local process can read an
unauthenticated `GET /ui`. `--embed-token` opts in for that process only and
prints a warning; `dt config set api.ui_embed_token 1` opts in persistently.
Either way the page says the token is present and may be retained in browser
history or caches. Set `api.ui_embed_token=0` to return to the default.

## Maintenance

```bash
dt maintenance stats
dt maintenance prune --older-than 90 --keep-runs 200 --vacuum
dt audit [--limit N] [--since T] [--until T] [--actor A] [--action X]
dt audit --verify
dt audit export --format jsonl [--out PATH] [filters]
dt audit sink [--flush] [--check]
dt metrics | export [--format md|json] [--include-sensitive]
dt config show [--reveal] | set <key> <value>
```

`config show` masks a value whose final key segment is a credential (`token`,
`secret`, `password`, `authorization`, `api_key`, `cookie`, or a `*_secret_ref`
/ `*_api_key_ref` reference) and prints `[REDACTED]` in both the table and
`--json`. The key stays visible so an operator can see that it is set.
`--reveal` prints the values in clear for a support workflow. `config set`
masks its confirmation the same way, so the value does not land in a pasted
transcript.

The match is on the final segment, not a substring: `budget.max_tokens` and
`api.ui_embed_token` are a limit and a switch, not secrets, and stay readable.

## Audit chain

Migration v21 gives every `audit` row a `seq`, `prev_hash` and `hash`
(`sha256` over the canonical row body, with sensitive keys redacted **before**
hashing), plus a periodic `audit_checkpoints` table of Merkle roots built from
the `#261` primitives. Rows that existed before v21 are hashed in `rowid` order
and marked `legacy=1`; the chain covers them from the migration point, and a
checkpoint over them is written during the migration.

```bash
dt audit --verify            # exit 1 on the first bad row; never rewrites
dt audit export --format jsonl --out audit.jsonl
dt audit export --format jsonl --actor agent --since 2026-12-01T00:00:00Z
```

`--since` (push only; `pull --since` exits non-zero with a repair hint) and `--until` compare instants, not strings: `audit.ts` carries both
`+00:00` and `Z` spellings, so both sides are parsed before comparison and
either spelling of the same instant selects the same rows.

`--verify` recomputes the chain and the checkpoint roots, stops at the first
bad row, and reports its `seq` and reason. It reads the database and never
repairs it. A successful verification appends an `audit.verified` row; a
failure does not.

`export` refuses to run when verification fails. Output is `daythread.audit.v1` JSONL: one header line `{"format","exported_at"}`, then one object per
row with `seq, ts, actor, action, target, detail, trace_id, prev_hash, hash`.
A file export is written to `<PATH>.partial`, fsynced and renamed only on
success, so an interrupted export is visibly marked and never mistaken for a
complete one. The export itself is audited as `audit.exported` with its row
count and SHA-256.

`--since/--until/--actor/--action` filter the listing and the export; `--verify`
always checks the whole chain. Metrics: `audit.rows`, `audit.verify_ms`,
`audit.export_rows`, `audit.sink_sent`, `audit.sink_errors`,
`audit.sink_refused`.

### SIEM sink (opt-in)

The sink is off unless `audit.sink.enabled=1`. It posts OTLP/HTTP JSON logs to
`audit.sink.endpoint`, and only a host in `audit.sink.allow_hosts` may be
contacted; the URL must not embed credentials, and a public host needs HTTPS.

```bash
dt config set audit.sink.enabled 1
dt config set audit.sink.endpoint https://siem.example.test/v1/logs
dt config set audit.sink.allow_hosts siem.example.test
export DAYTHREAD_AUDIT_SINK_TOKEN=...   # or audit.sink.token; never printed
dt audit sink --check
dt audit sink --flush
```

The local `audit` table is the queue. A committed write only records the row;
`audit()` never opens a socket, so a slow or blackholed SIEM cannot add latency
to the CLI, HTTP server, or scheduler. `dt audit sink --flush` drains the queue,
a maintenance tick drains it as well, and `audit.sink.background=1` (default
off) adds a bounded in-process flusher on its own thread with
`audit.sink.batch_size`, so no separate daemon or systemd unit is required. The
cursor advances only after a 2xx. The sink is an external send, so every drain
path first consults the same egress controls as connectors and MCP:
`dt freeze external` and `dt safe-mode on` both refuse it before any socket
opens and increment `audit.sink_refused`, leaving `audit.sink.last_seq` and the
queued rows untouched so they drain after `dt unfreeze` or `dt safe-mode off`.
`dt audit sink` reports `gate: refused (frozen|safe_mode)`. A crash or refusal
replays it; a delivery failure increments `audit.sink_errors` without rolling
back or dropping the local row, and `dt audit sink --flush` retries.

### Retention

`dt maintenance prune` deletes only a contiguous old prefix covered by a
**full** verified export. It keeps the newest checkpoint window, stores the
last removed row as the chain floor, and audits `audit.retention.pruned`.
Filtered or `.partial` exports never advance the watermark, and an enabled
sink blocks deletion above its cursor.

## Container

`Dockerfile` builds an image that runs as uid `10001`, never root, with
`DAYTHREAD_HOME=/data` as the only writable path. A read-only root plus a
`/data` volume is supported:

```bash
docker volume create daythread-data
docker run --rm --read-only --tmpfs /tmp \
  -v daythread-data:/data daythread:latest doctor
```

The CI `docker-sandbox` job asserts the runtime uid is exactly `10001` and
writes a probe to `/data` in both the default and `--read-only` forms. No Docker socket is
mounted; publish a server on loopback (`-p 127.0.0.1:8765:8765`) unless a
reverse proxy adds TLS and authentication.

## Environment

| Variable | Purpose |
|---|---|
| `DAYTHREAD_HOME` | data directory |
| `DAYTHREAD_BIN` | desktop shells' `dt` path |
| `DAYTHREAD_PASSPHRASE` | sync passphrase |
| `DAYTHREAD_BACKUP_PASSPHRASE` | encrypted backup passphrase |
| `DAYTHREAD_RELAY_TOKEN` | relay bearer token |
| `DAYTHREAD_RELEASE_KEY` | HMAC release key |
| `DAYTHREAD_AUDIT_SINK_TOKEN` | bearer token for the optional OTLP audit sink |
| `DAYTHREAD_LOG_LEVEL` | structured log level |

Exit code `0` on success, `1` on a handled error, non-zero from the OS for
fatal failures.

## Errors

Every failure is one taxonomy entry (`docs/ERRORS.md`): a stable `code`, a
`category`, a `retryable` flag, human `remediation` and a random `trace_id`.
The default output is one `error:` line plus the next step, the code and the
trace id:

```
error: amount must be positive
code: validation_error (usage, retryable=false)
next: Fix the input named in the detail and retry; `dt --help` lists accepted values.
trace: 5f0c2a9d8b1e4a6c9d3f2b7e1a0c4d8e
```

`dt --json` keeps stdout exactly one machine document (empty when the failure
happens before output) and writes the RFC 9457 problem document to stderr,
ending with the same `error:` line. `dt --debug` is the only mode that prints a
traceback; it never appears otherwise. The HTTP API and the local UI use the
same document (`application/problem+json`), and `docs/ERRORS.md` is generated
from `daythread/errors.py` with `python3 -m daythread.errors`.
