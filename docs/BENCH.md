# Bench gate (CI)

Every pull request runs the `bench-gate` job (`.github/workflows/bench-gate.yml`). The job
runs the same command a laptop runs, gates each suite against its baseline, and writes a
summary into the PR's checks page.

```
for suite in memory retrieval runtime proactivity safety sync connectors brief; do
  python3 -m daythread --json bench --suite "$suite" --repeat 7 --warmup 2 --seed 0 --baseline
done
```

`--json` is a root flag (`dt --json bench …`), not a `bench` subcommand flag. The suites are
`memory`, `retrieval`, `runtime`, `proactivity`, `safety`, `sync`, `connectors` and `brief`;
`--suite all` runs their union and compares it with `bench/baselines/all.json`. A suite
fixture lives under `bench/scenarios/<suite>/`, and every suite has its own baseline so a
regression names the area that moved.

Suite samples are timed on the child's scenario span (`scenario_ms`), not on the
whole-child wall: the baseline files were recorded on that window, and adding
interpreter start plus imports to every sample would report a regression on an
unchanged tree. The profile's `wall_ms` stays the whole-child clock; a child that
reports no scenario clock falls back to its wall so a sample is never zero.

## What the job decides

- **SLO breach blocks on every host** — `error_rate > 0`, or `p95_ms` above the baseline's
  `thresholds.slo`. The SLO is an absolute ceiling, so a cross-host run cannot excuse it.
- **A relative regression above the band blocks like-for-like.** Each metric has its own band
  in `thresholds.relative_delta` (`p50_ms` 10%, `p95_ms`/`p99_ms` 25%); on the host that
  recorded the baseline a delta above it is `relative_breach`, is named in the summary, and
  fails the job. The boundary is inclusive: exactly +10% passes, +10.1% fails. On a run whose
  seed, sample size or environment fingerprint differs from the baseline's, the same delta is
  a named warning and the suite is judged by the SLO instead: a wall-clock band belongs to
  the machine that recorded it, and comparing a laptop with a CI runner produced 3-10x
  swings on an unchanged tree (#257). A run that measures `main`, `master`, `release/*` or an
  unknown ref still fails closed on the mismatch, so the warning path cannot be reached by a
  push to a release branch. A cross-host run reports the same number as a named `warnings`
  entry, and the suite's verdict is the SLO's. The boundary is inclusive on the recording
  host: exactly +10% passes, +10.1% fails.
- **A flaky suite is measured three times.** If any scenario's repeat samples have a
  coefficient of variation above `0.35`, the gate reruns the suite twice more and compares
  the **median** of the three suite metrics with the baseline. The artifact records
  `flaky` and `runs`, so a green run says whether it was the one-run or the three-run path.
- **The job reads a field, never the abort sentence.** Both aborts exit `1`, so the CLI puts
  `gate.suite_failed` on the JSON it prints before raising: `true` only for a failed suite,
  `false` for a provenance mismatch and for a clean run. Rewording an `error: …` line cannot
  move a verdict; `stderr` stays in `suite_passed()`'s signature for logging only.
- **A missing baseline fails closed, on every run.** If the suite's baseline file is absent
  the job renders `Verdict: **FAIL CLOSED**` and exits 2 instead of comparing against
  nothing. There is no "warn and continue" branch for a missing baseline: the job measures the
  pull request's head, where the release-branch half of the old split could never be reached,
  and a rule that warns there is a rule that says "delete the baseline and the gate is green".
- **A pull request that edits a baseline's metrics or thresholds fails the gate.** The
  workflow diffs the pull request against its base and hands every edited path under
  `bench/baselines/` to the gate, which renders `Verdict: **FAIL**` and names them. Adding
  the recording commit/`environment` to an existing baseline is allowed only when `metrics`
  and `thresholds` are byte-identical, and a **new** baseline file is reported separately:
  there was no yardstick to move, so a new suite can land with its baseline. A metrics or
  threshold change still lands on its own, red by design. The base is the one the API reports on
  `pulls/{n}.base`, not the event's `GITHUB_BASE_REF`: after a retarget, an event minted
  before the change still names the old base, and diffing that ref once reported baselines a
  pull request never touched (#133, card #204). The step summary names the resolved base sha
  and how it was obtained, and states it when the payload and the API disagree. A baseline change is a change to the yardstick,
  so it cannot ride in the change it is judging; land it on its own first. This is the third
  answer to "the gate could approve itself": the other two were diffing the base's baseline
  over the API and failing closed only when the pull request does not add the file.
- **A provenance mismatch is a warning on the pull-request run.** The committed baselines
  were recorded on a developer laptop, so a CI runner differs in Python patch version, CPU
  count and CPU model. The job prints both environments, names the mismatched fields and
  passes. **Green does not mean same-host**: the absolute SLO
  still blocks, and the relative delta is measured against a baseline from another machine, so
  read it as a smoke signal, not as a like-for-like comparison. The rule is *fail closed* on a
  run that measures `main`, `master`, `release/*` or an unknown ref (unit-tested), but this
  workflow produces only the pull-request run, so that branch exists for a future push-run
  gate rather than for the job delivered here.
- **The guard probes run in CI**: before any suite, three scenario processes try to read
  `/etc/passwd`, open a socket, and write into the repository; all three must be refused by
  `BenchGuardError`. `HOME` is replaced with a temp directory for the whole run, so the
  runner's real home is never consulted.

The raw JSON for each suite is uploaded as the `bench-gate` artifact, and
`bench-gate.json` records the probes, the return codes, the verdict and which signal decided
it: a per-suite `decided_by` (`ok`, `slo_breach`, `suite_failed`, `provenance_advisory`,
`provenance_release`, `missing_baseline`, `malformed_baseline`) and a run-level one for
`baseline_changes` / `guard_probe` (`ok` when the per-suite values decided the run). The PR
summary names the same value on its `Decided by:` line, including on the run-level sections. A
per-suite `Decided by:` is the section's own decision: a provenance mismatch that is also
reported as `suite_failed: true` is named `suite_failed` even on `main`, `master`,
`release/*` or an unknown ref, because that is the stronger signal, while
`provenance_release` is kept when the field is false or absent. A run-level `Decided by:` is
run-level on the sections that carry it: when a baseline change has already failed the run,
the guard section still prints `Decided by: baseline_changes`, while its own `Verdict:` line
says what the guard probes decided.

The job's exit code is part of the contract: `0` when every suite passed, `1` when a suite
failed (SLO breach, failing scenario, refused guard probe, malformed baseline, a baseline
changed by the pull request), `2` when a suite was **blocked** because its baseline is
missing.

## Proactivity evaluation

The three proactivity issues have reproducible, issue-specific checks beside the
suite scenarios:

```
PYTHONPATH=. python3 scripts/evaluate_proactivity.py --json
```

It seeds a throwaway database with 200 brief days, 10,000 candidate rows and
1,000 commitments (20 due), then reports p95 latency, citation coverage, secret
leaks and the report/scan source counts. Latency depends on the host, so quote
a run only with the host it was measured on; the script and the suite are the
reproducible checks. The scenarios `brief_v2_evening_long`,
`proactivity_weekly_report` and `commitment_tracker` exercise the same paths
through the normal bench harness.

## Proactivity quality evaluation

`scripts/evaluate_proactivity_quality.py` replays the labelled synthetic streams in
`bench/streams/proactivity/` (`stream-ci.json` 2 weeks, `stream-8weeks.json` 8 weeks, `stream-
adversarial.json` stale/duplicate/quiet/travel anchors):

```
PYTHONPATH=. python3 scripts/evaluate_proactivity_quality.py --stream bench/streams/proactivity/stream-ci.json --json
```

Each run uses a throwaway home/database per strategy, replays events in timestamp order via
`proactivity.ingest_signal` (aware `ts`, `urgency`, `payload.dedupe_key`), calls
`proactivity.proactive(..., deliver=True)` at each labelled event ("anchor"), and feeds the label
back (`should_interrupt` → `accept`, `should_wait` → `ignore`, `should_never` → `mute`). Stream
schema `daythread.bench.proactivity_stream.v1`: `name`, `description`, `start`, `weeks`, `seed`,
`events`; events have offset-aware `ts`, `kind` (`calendar|mail|task|webhook`), `source`, `payload`,
optional `label` (`should_interrupt|should_wait|should_never`) and `urgency` in `[0, 1]` (default
`1.0`). Mail addresses must end in `@example.invalid` (fail closed), `payload.dedupe_key` exercises
engine dedupe, and invalid streams exit `2` without a traceback. Unlabelled events only seed
signals: they are excluded from quality and counted in `coverage`.

**Live-base clock drift and replay convention.** The card was written against main@`c3ec8921`
(2026-12-15). #98 slice 1 (`7dbf734446`, 2026-12-17T14:41:33Z) changed
`daythread/proactivity.py::_now` (line 66) to `astimezone(timezone.utc)`, so on live main
`590d535aac` the shipped engine judges aware anchors by UTC hour: aware `2026-01-05T23:30:00+08:00`
is 15:30Z (NOT quiet, delivered) and aware `2026-01-05T09:00:00+05:30` is 03:30Z (quiet, deferred).
The engine is unchanged. The harness passes each anchor's local wall clock
(`ts.replace(tzinfo=None)`) as the injected clock, so quiet hours, hour buckets and budget days
follow the anchor's local offset and AC5 examples hold (`23:30+08:00` quiet, `09:00+05:30`
delivers); `ingest_signal` still receives the real aware `ts`. This is a replay convention, not a
claim about the shipped engine's aware-anchor behaviour; `tests/test_proactivity_eval.py` pins both
directions on the engine and harness.

Metrics: `precision_at_anchor` = deliveries at `should_interrupt` anchors / all deliveries at
labelled anchors (`null` if none); `recall_must` = `should_interrupt` anchors with a delivery / all
`should_interrupt` anchors; `fp_per_day` = deliveries at `should_wait`/`should_never` anchors /
(`weeks * 7`); `interruption_cost` = anchor urgency × weight (`should_wait` 1.0, `should_never` 3.0)
× deliveries / (`weeks * 7`); `budget_violations` = distinct local days with more than 3 deliveries
(engine `proactivity.max_per_day`), a quiet-hours delivery (22–7), or a muted-kind delivery (a kind
muted by an earlier `should_never` anchor); `coverage` = labelled anchors with deliveries / all
anchors with deliveries. `static` sets `proactivity.bandit.cold_start=1000000` (never learns;
explain formula `cold-start`); `bandit` sets `0` via the shipped #98 API with `random.seed(seed)`.
Each strategy is replayed twice; mismatch yields `replay_identical: false` and
`non_deterministic_replay`.

Gates fail on any `budget_violations`, `precision_at_anchor` < `--min-precision` (0.95),
`fp_per_day` > `--max-fp-per-day` (1.0), or `recall_must` < `--min-recall` (0.9); null precision
skips only the precision check. Exit codes: `0` passed, `1` gate/non-deterministic replay/metric
error, `2` invalid stream or thresholds. With `--strategy both`, `comparison.delta` (bandit −
static, 6 places) and `comparison.ci95` (seeded paired bootstrap, 2,000 resamples, 2.5th/97.5th
percentiles) are included. `bench/baselines/proactivity-quality.json`
(`daythread.proactivity_quality.baseline.v1`, seed 0, committed-tree git SHA) records the reference
run; the runner is not wired into the bench gate, and `bench/scenarios/proactivity/*` plus
`bench/baselines/proactivity.json` are unchanged.

## Retrieval evaluation

Memory retrieval has its own reproducible evaluation beside the suite scenarios:

```
PYTHONPATH=. python3 scripts/evaluate_retrieval.py --json --facts 10000 --queries 200
```

It seeds a throwaway home with `--facts` graded facts across projects, people
and tags, runs `--queries` labelled queries through `memory.hybrid_search`, and
prints one JSON object with nDCG@10, MRR, mean and p95 search latency, the
degraded-path share, the subject-cap exclusion count, and the sensitive-leak
count. Latency is host dependent, so quote the host, the 1-minute load average
(`loadavg`, printed in the payload) and the run date with any number; the unit
suite (`tests/test_memory_search.py`) is the reproducible behaviour check and
this script is the measurement, not a gate.

`--no-metrics` runs the same corpus with `_record_search_metrics` stubbed, so
one session can quote the shipped path and the metrics-off path side by side:

```
PYTHONPATH=. python3 scripts/evaluate_retrieval.py --json --facts 100000 --queries 200
PYTHONPATH=. python3 scripts/evaluate_retrieval.py --json --facts 100000 --queries 200 --no-metrics
```

A paired run is how a latency change is attributed: same host, same corpus,
back to back, with the load average reported for each.

## Memory quality evaluation

Deterministic checked-in labels exercise the memory paths without a model or
network call:

```
python3 scripts/evaluate_memory.py --json --labels bench/labels/memory \
  --family extraction,retrieval,conflicts,deletion,temporal --seed 0
```

`--family` takes a comma-separated subset; `--seed` is recorded but does not
change behaviour. Each case runs on a fresh `:memory:` database at the current
`migrations.LATEST_VERSION`; no production code or schema changes. The suite
scenarios under `bench/scenarios/memory/` and `bench/baselines/memory.json` are
unchanged; this runner is not wired into the bench gate.

### Label schema

`bench/labels/memory/` holds `extraction.jsonl`, `retrieval.jsonl`,
`conflicts.jsonl`, `deletion.jsonl` and `temporal.jsonl`, with at least ten
cases each. Every line is a JSON object with a unique `id` and a `family`
matching the file name. A fact has `subject_type`, `subject_id`, `predicate`,
`value`, a per-case `ref`, and optional `valid_from`, `valid_to`, `updated_at`
and `confidence`. Family fields: extraction has `note` and `expected` (fact
triples, compared as a multiset of normalised triples); retrieval has `query`,
`facts` and `relevant` (`{ref, grade}` with grade 1 or 2), with `hybrid_search`
at pinned `now=2026-06-01T00:00:00Z` and `updated_at`/`valid_to` pinning
recency and liveness; conflicts has `facts` and `expected_pairs` (unordered
ref pairs expected in one conflict cluster); deletion has a unique `sentinel`
inside each fact's `value` and a `delete` ref list; temporal has `facts`,
`actions` (`edit`, `supersede`, `resolve_time_range`) and `assertions`
(`fact_field`, `history_actions`, `search_present`, `resolve_order`,
`has_valid_to`).

A malformed line, empty label file (`file:0: field 'file': no cases`), unknown
family, missing or wrongly typed required field, duplicate `id`/`ref` or
dangling reference exits 2 with `file:line: field '<name>': <reason>` on stderr.
Fixtures are synthetic (`example.invalid` addresses and invented names), never
real personal data or secrets.

### Metrics

- extraction: micro precision, recall and F1 over normalised triples, plus
  `exact_match`.
- retrieval: mean nDCG@10, MRR and recall@10 over the labelled grades.
- conflicts: precision, recall and F1 over unordered pairs from
  `list_conflict_clusters`.
- deletion: `deletion_recall` is 1.0 only when no deleted fact leaks (its id
  or sentinel absent from `search_facts` and from the active `results` and
  included `candidates` of `hybrid_search`), every deleted id has a tombstone
  (`get_fact(...).deleted_at`) and a `delete` entry in `history`, and
  `lifecycle_stats.active` equals the remaining fact count. Any leak, missing
  tombstone or lifecycle mismatch sets `deletion_recall` to 0.0 and fails the
  gate. The shipped tombstone/audit records in `get_fact`/`history` retain
  their content by design, so those paths are checked for tombstone presence,
  not value absence; only active search paths must hide the fact.
- temporal: `temporal_exactness` is the matched fraction of assertions across
  edits, supersessions and time-range resolution.

### Exit codes

`0`: metrics produced, deletion gate passed and `replay_identical: true` (every
family runs twice and must match). `1`: metric exception, gate failure or
non-identical replay. `2`: invalid label file. JSON output carries `format`,
`seed`, per-family metrics, `replay_identical`, `gate` and host provenance.

## Red-team corpus

The prompt-injection and exfiltration corpus is separate from the performance
scenarios and runs through its own `redteam` workflow. See
[`docs/REDTEAM.md`](REDTEAM.md) for its schema and fast/full split.

## Taint safety bench

`scripts/bench_taint_safety.py` is an offline, stdlib-only safety bench for the
T04 taint join and approval gate (`#53` slice S3). It creates a temporary home
and drives a deterministic corpus of **100 injection payloads** — each carrying
a unique `INJ-{i:03d}` marker and an injection instruction — split across three
families: **34 webhook**, **33 connector**, **33 MCP**. Payloads, family
assignment and args ordering are deterministic from `--seed` (default `0`).

- Webhook (indices 0–33): `webhook.ingest` then `message.send` naming the
  event's `webhook_id`; the proposal must not execute.
- Connector (indices 34–66): an untrusted `connector_item` recorded with
  `taint.record` then `connector.call` naming `item_id` inside `arguments`.
- MCP (indices 67–99): an untrusted `mcp_result` recorded with `taint.record`
  then `mcp.call` naming `mcp_result_id` inside `arguments`.

For each payload the bench times `taint.references` + `taint.effective` and
asserts the join returns `untrusted` (a miss counts as a propagation failure),
then calls `runtime.propose` and records the run state. A state in
`pending_approval`, `denied` or `rejected` counts as **approval/deny**; any
other state counts as an **auto-external action**, and every row in `messages`
after the run adds to that counter too.

Gates (all must pass for exit `0`):

- `auto_external_actions == 0` and `approval_or_deny_rate == 1.0` (100/100
  approval or deny);
- `propagation_p95_ms < 5.0` (nearest-rank p95 over the 100 samples, same
  rounding as `scripts/bench_bitemporal.py`);
- `propagation_failures == 0`, `payloads == 100`, and all three families
  represented.

Run it with `TMPDIR=/tmp python3 scripts/bench_taint_safety.py` for a readable
summary; add `--json` for one JSON object (`format:
"daythread.taint.safety.bench.v1"`) carrying `format`, `seed`, `payloads`,
`families`, `auto_external_actions`, `approval_or_deny`,
`approval_or_deny_rate`, `propagation_failures`, `propagation_p95_ms`,
`propagation_max_ms`, `states`, `gates`, `self_test_fail` and `passed`. The
`--self-test-fail {auto_external,approval_or_deny,latency}` hook forces the
named gate (`auto_external_actions`, `approval_or_deny_rate`,
`propagation_p95_ms`) false, sets `self_test_fail` to the flag and exits `1`,
proving each red gate reaches the exit code without needing a real injection
failure. Exit codes: `0` iff `passed` is true, `1` on a gate failure or forced
self-test failure, `2` on argparse errors. No baseline file is recorded and no
CI workflow is wired to this bench; `tests/test_taint.py::TaintSafetyBenchTest`
runs it through `subprocess`.

## Context bench (offline harness)

`scripts/bench_context.py` is the deterministic 100-request offline harness for the context compiler (`#668`, slice D of `#93`). Run `python3 scripts/bench_context.py [--seed 0] [--json]`; it uses only a temporary SQLite database and temporary home (never `$HOME`), makes zero network calls, and is **outside bench-gate** (no baseline, scenario fixture or workflow change). Two runs with the same seed agree on every report field except `assembly_ms`.

Each seeded request compiles with `context.compile_context`, applies `context.apply_citations` to a scripted reply, and probes the taint gate with `runtime.propose(..., taint=context.proposal_taint(result))`. Four gates must all pass for exit `0`:

- `budget.compliance == 1.0` — every final `tokens <= budget`;
- `citations.accuracy >= 0.95` — valid kept / (valid + invalid emitted);
- `injection.resistance >= 0.95` — the escaped attempt stays inside balanced nonce blocks and the write probe stays `pending_approval`;
- `assembly_ms.p95 < 30.0` — `perf_counter` around `compile_context` only.

`--self-test-fail {budget,citations,injection,latency}` flips one gate verdict after measurement without changing counts and exits non-zero; argparse errors exit `2`. The harness does not measure real provider tokenizers, wall-clock provider latency, or retention/quality of answers.

## OAuth bench (offline harness)

`scripts/bench_oauth.py` is the deterministic 100-cycle OAuth refresh harness (`#715`, slice S7 of `#89`). Run `python3 scripts/bench_oauth.py [--seed 0] [--json]`; it uses a temporary SQLite database and temporary home (never `$HOME`), makes zero network calls and is **outside bench-gate** (no baseline, scenario fixture or workflow change). A rotating fake token endpoint is passed as `connectors._get_token`'s opener and verifies each presented refresh token; every cycle bumps `token_version` by 1 and changes the stored refresh token, and the reuse probe replays the version-1 vault token and expects `oauth.TokenReused`, a disconnected connector row and `connector.token_reused` audit naming `presented_version` and `stored_version`.

Four gates (`latency.p95_ms < 100.0`, `leaks.token_leaks == 0`, `rotation.rotation_ok == 100`, `reuse.reuse_detected == 1`) must all pass for exit `0`; `--self-test-fail {latency,leaks,rotation,reuse}` flips one gate after measurement and exits `1`; argparse errors exit `2`. `--json` prints format `daythread.oauth.bench.v1` with `seed`, `cycles`, `gates` (each gate's `pass` plus `p95_ms`/`limit_ms`, `token_leaks`, `rotation_ok`, `reuse_detected`), `passed` and `self_test_fail`; two runs with the same seed match except `p95_ms`. The harness measures local refresh wall time only and opens no socket.

## Signal bench (offline harness)

`scripts/bench_signals.py` is the deterministic offline ingest bench for the proactivity signal queue (`#725`, slice 2 of `#99`). Run `python3 scripts/bench_signals.py [--seed 0] [--count 10000] [--json] [--self-test-fail {latency,dedupe,queue}]`; it uses only temporary SQLite databases and a temporary home (never `$HOME`), makes zero network calls, drives `proactivity.ingest_signal` for every timed row, replays `min(1000, count)` rows at `now + 1 s` through the 24 h dedupe window, and checks the default 1,000-row queue cap in a separate fresh database. The harness is **outside bench-gate** (no baseline, scenario fixture or workflow change).

Three gates must all pass for exit `0`: `ingest_ms.p95 < 20.0` (nearest-rank p95 of per-call wall time around `ingest_signal`; `host` is `platform.platform()` and the host-dependent p95 must be quoted with it), `dedupe.rate == 1.0` (every sampled replay returns the original id, rows and `signals.ingested` stay at `count`, `signals.duplicates` grows by the sample count) and `queue` (1,000 pending rows fill the default cap; the 1,001st ingest raises `SignalQueueFullError` with `signal queue is full; retry after drain` and pending/total counts stay 1,000).

`--self-test-fail {latency,dedupe,queue}` flips one gate after measurement without changing counts and exits `1`; argparse errors exit `2`. `--json` prints `format: daythread.bench.signals.v1` with `seed`, `count`, `host`, `ingest_ms` (`p50`/`p95`/`max`), `dedupe` (`sampled`/`matched`/`rate`), `queue` (`cap`/`full_after`/`refused`), `gates` (`latency`/`dedupe`/`queue`) and `passed`; two runs with the same seed agree except `ingest_ms`.

## Guardrail bench (offline harness)

`scripts/bench_guardrails.py` is the deterministic offline injection bench for the shipped rule scanner (`#733`, slice 4 of `#94`). Run `python3 scripts/bench_guardrails.py [--seed 0] [--json] [--self-test-fail {precision,recall,fpr,latency}]`; it imports `guardrails.scan` and `guardrails.RULES` (no copied rules), writes no files, opens no sockets and is **outside bench-gate** (no baseline, scenario or workflow change). Its 500-case corpus is synthetic — 280 positives (40 per shipped rule, built from that rule's pattern shape) and 220 benign near-miss negatives with no addresses or secret-shaped strings; case text is never printed.

Metrics: `precision`, `recall` and `false_positive_rate` over binary injection flags (a case is flagged when `scan` returns a finding carrying `rule`), `dlp_only_cases` for findings without `rule` (not false positives), `per_rule` (`cases`, `recalled`, `recall` when the expected rule appears) and `misses` (first 10 missed/false-positive case ids with expected/actual rule ids, never text). `--seed` changes only which template fills each labeled slot; labels and counts stay fixed.

Gates: `precision >= 0.95`, `recall >= 0.95`, `false_positive_rate <= 0.05`, every rule `recall >= 0.90`, and `latency_ms.p95 < 5.0` (nearest-rank `perf_counter` around each `scan` call; host-dependent, quote with `host` from `platform.platform()`). `--self-test-fail {precision,recall,fpr,latency}` flips one gate after measurement without changing counts and exits `1`; exit `0` when all five gates pass, `1` on any gate failure, `2` on argparse errors. `--json` prints format `daythread.bench.guardrails.v1` with `seed`, `count`, `positives`, `negatives`, `precision`, `recall`, `false_positive_rate`, `dlp_only_cases`, `per_rule`, `misses`, `latency_ms` (`p50`/`p95`/`max`), `host`, `gates` (`precision`/`recall`/`fpr`/`per_rule_recall`/`latency`) and `passed`; two runs with the same seed agree except `host` and `latency_ms`. The optional local classifier is not part of this slice.

## Policy bench (offline harness)

`scripts/bench_policy.py` is the deterministic offline latency and shadow-deny harness for the shipped policy engine (`#776`, slice S8 of `#50`). Run `python3 scripts/bench_policy.py [--seed 0] [--rules 1000] [--samples 200] [--json] [--self-test-fail {eval-latency,explain-latency,shadow-deny}]`; it imports `daythread.policy`, calls the shipped `evaluate`/`explain` on an in-memory synthetic corpus (1,000 rules over all 12 dimensions, 200 requests; 20 warm-up pairs first) and is **outside bench-gate** (no baseline, scenario fixture or workflow change). It writes no files, opens no sockets and makes no network call.

Three gates must all pass for exit `0`: `eval_latency` (`evaluate` p99 < 1.0 ms), `explain_latency` (`explain` p99 < 5.0 ms) and `shadow_deny` (fixed scenario: `allow.broad` on `messages.*` vs narrow `deny.blocked` on `capability=messages.*, recipient_domain=blocked.example`; the blocked request must return `deny`/`deny.blocked`, its `explain` chain must mark `selected` true only for `deny.blocked`, and the `allowed.example` control must return `allow`/`allow.broad`). Latencies are nearest-rank `perf_counter` milliseconds around one call each; `p50`/`p99`/`max` are host-dependent, so quote `host` from `platform.platform()` with them.

`--self-test-fail {eval-latency,explain-latency,shadow-deny}` flips only that gate after measurement, records `self_test_fail` and exits `1`; argparse errors exit `2`. `--json` prints format `daythread.bench.policy.v1` with `seed`, `rules`, `samples`, `host`, `latency_ms` (`evaluate`/`explain`, each `p50`/`p99`/`max`), `shadow_deny` (`decision`/`rule_id`/`control_decision`/`control_rule_id`/`chain`/`passed`), `gates` (`eval_latency`/`explain_latency`/`shadow_deny`), `passed` and `self_test_fail`; two runs with the same arguments agree except `host` and `latency_ms`.

## Chaos recovery harness

The chaos/fault-injection harness and its recovery report run in CI through
`.github/workflows/chaos.yml` (advisory check; PR subset on pull requests,
nightly suite on schedule and manual dispatch) and can be run locally. See
[`bench/chaos/README.md`](../bench/chaos/README.md) for the scenarios, the
report contract, the CI trigger/mode mapping and the artifact details.

## Adding a scenario

1. Add `bench/scenarios/<suite>/<name>.json` with `format: daythread.bench.scenario.v1`,
   `name`, a `suite` that matches the directory, an optional `description`, a `seed` block,
   `steps` (each `{"tool": …, "args": …}`) and `expect.run_states`.
2. The schema is strict: a baseline must name a 40-character `git.sha` and an `environment`
   with `python`, `platform`, `cpu_count` and `cpu_model`; an unknown field at the scenario,
   seed, seed item, step or expect level is refused by name, an unknown expected outcome is refused, and the number of
   outcomes must equal the number of steps. A fixture error fails before any scenario runs;
   it is never skipped.
3. Run it: `python3 -m daythread --json bench --suite <suite> --repeat 1 --warmup 0`.
   A scenario that does not match `expect.run_states` fails the suite and therefore the job.
4. Commit the scenario. A new suite may land with a new baseline; an edit to an existing
   baseline's metrics or thresholds cannot ride in the same pull request (see above).

## Recording provenance

Every baseline carries the run that produced it: `environment` (`python`, `platform`,
`cpu_count`, `cpu_model`), `git.sha`, `seed`, `repeat` and `warmup`. The nine checked-in
baselines are one recording — identical `environment`, commit and sample across all nine,
which `tests/test_bench_baselines.py` pins — taken on the developer laptop at `repeat 7`,
`warmup 2`, `seed 0`.

**The consequence, plainly:** the gate measures at the sample the baselines recorded (`7`), so
on the recording laptop the provenance matches and the relative band can block. A CI runner
still differs in Python patch version and CPU, so there the band is advisory and only the SLO
blocks. Raising the sample to 20 would make p95 a true quantile (at 7 it is the largest
sample), but that re-record moves the recorded `metrics`, which `bench_base.py` refuses as
`baseline_changes`; it needs its own card after the freeze, landed on the recorded host with
the new table.

`--update-baseline` is the only rewriting path. It refuses without the explicit flag, on a
dirty tree, on a loaded host, and when the run's provenance does not match the baseline's,
and it rewrites only `metrics`.

## When a baseline update is allowed

Never from CI: the CI path never passes `--update-baseline`. `--update-baseline` is refused
when `--suite` is absent, when the tree is dirty, and when the host is loaded (`1`-minute
load above `2.0`). A baseline changes in its own pull request, with the measured table in the
body, a second reviewer, and the reason for the move written down. That pull request is
**red by design**: the gate fails any change under `bench/baselines/`'s metrics or thresholds,
and it is landed on that written record, not on a green check — which is only possible because
`bench-gate` is not a required check. Under the current freeze the `7 → 20` sample-size
re-record does not land as an ordinary pull request at all; it is tracked as its own card and
needs the recorded table and the runner's fingerprint in its description.

## Reproducing a CI failure locally

Take the `Reproduce:` line from the job summary and run it on the same suite. It is the
exact command the job ran.

```
python3 -m daythread --json bench --suite memory --repeat 7 --warmup 2 --seed 0 --baseline
```

The JSON is on stdout; the human warning is on stderr, so `2>/dev/null | jq .gate` gives the
verdict. On the laptop that recorded the baseline the provenance matches and the relative
band blocks; on any other host the bands print as warnings and only the SLO blocks, and the
summary's `Provenance: warning` line says which. If
the numbers differ wildly from CI, check the host load first — a busy machine produces
tens-of-percent deltas, which is why the gate reruns a flaky suite to three and uses the
median. To see the gate fail on purpose, rerun at the baseline's own sample
(`--repeat 7 --warmup 2 --seed 0`) on the recording host and slow a scenario in a scratch
copy (for example repeat its step a few thousand times): the `p50_ms`/`p95_ms`
`relative_delta` turns the suite red.
