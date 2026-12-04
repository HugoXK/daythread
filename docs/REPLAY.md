# Replay

Replay reads a finished run back from the ledger and, in `dry-run`, re-executes
its local-only steps in a throwaway world to show what they would change. The
engine lives in `daythread/replay.py`; the CLI (`dt run replay`) and `verify`
mode are slice T07.4 (#250).

## Modes

| mode | slice | executes | writes |
| --- | --- | --- | --- |
| `inspect` | #248 | nothing | nothing |
| `dry-run` | #249 | local-only steps, in a fresh home and DB | only the throwaway home and DB |
| `verify` | #250 | reuses `dry-run` evidence | not implemented yet |

`inspect_run` reconstructs the plan, inputs, policy decisions, outputs and the
ledger trace from `runs` and `run_steps`. `dry_run` is the only mode that runs a
tool again, and it runs it against state no other run can see.

## Dry-run contract

- The replay gets a fresh home directory and a fresh database under one temporary
  root. The source database is opened read-only in practice: `dry-run` only
  issues `SELECT`s against it, and `tests/test_replay_dry_run.py::IsolationTest::test_source_run_is_not_mutated`
  compares the source DB file hash and row counts before and after.
- A step whose tool routes to a replay adapter is **never called**. Its recorded
  response is the evidence, and `diff.outbound` lists the suppressed call with
  `attempted: false`. The socket is not opened:
  `::IsolationTest::test_recorded_external_step_never_connects` patches
  `socket.socket.connect` to raise.
- A step with no routing entry is a local step and is executed. A model-mediated
  step (`brief.generate`) is a recorded boundary, not a local one: the dry-run
  reads the composed brief from its `model` recording and never reaches a
  provider, so a configured provider is unreachable
  (`::ModelStepTest::test_model_step_is_replayed_from_its_recording_without_a_provider_call`
  patches both the tool handler and `models.ask` to raise).
- The whole plan is validated before the first step runs: a missing step id, a
  duplicate id, a tool this build no longer has, or an external step with no
  adapter route refuses the replay instead of leaving half its effects behind
  (`::InputValidationTest::test_bad_step_sequence_is_refused_before_execution`,
  `::InputValidationTest::test_unknown_adapter_is_refused_before_execution`).

### Fail-closed reasons

A cross-boundary step without usable evidence stops the replay at that step;
later steps do not run.

| `missing.reason` | when |
| --- | --- |
| `absent` | no recording row for this run, step and adapter |
| `corrupt` | the row exists but its JSON no longer parses |
| `truncated` | the stored response was bounded, so it is not the full result |

`::FailClosedTest::test_missing_recording_stops_at_the_step` also asserts the
step id and that the next step did not run; `::FailClosedTest::test_corrupt_recording_is_reported_not_raised`
and `::FailClosedTest::test_truncated_recording_is_refused` cover the other two.

A local step that raises is reported, not raised: `status` is `step_failed` and
`error` names the step, the tool, the exception type and a redacted message
(`::StepFailureTest::test_local_step_failure_is_reported_not_raised`).

### Status values

| `status` | meaning |
| --- | --- |
| `identical` | the replay changed no file and no row |
| `different` | at least one file or row changed |
| `missing_recording` | stopped at a step whose recording is absent, corrupt or truncated |
| `not_replayable` | the run records a clock or uuid source it could not inject |
| `step_failed` | a local step raised during the replay |

Suppressed outbound calls are evidence, not a difference: a recorded external
step leaves `status` at `identical`. A run whose `not_replayable` marker lists a
source is refused before the temporary world is created
(`::DeterminismTest::test_not_replayable_is_refused_before_execution`).

## Side-effect diff

`diff.files` carries one entry per changed path: `step_id`, `path` relative to
the replay home, `op` (`added`, `changed`, `removed`), `sha256` of the new
content (the old content for `removed`) and `previous_sha256`. Files are
snapshotted around each step, so a later step overwriting a file an earlier step
created is a `changed` entry, not a second `added`
(`::DiffTest::test_overwriting_a_replayed_file_is_a_change`).

`diff.rows` carries `table`, `pk` and `op` (`insert`, `delete`, `update`) for
every user table in the replay database, taken as one before/after snapshot.
Engine bookkeeping is excluded: the run ledger, the sync op log, audit, metrics
and settings are written with fresh UUIDs or wall-clock stamps and describe how
the engine logged a write, not what the run changed. Including them would make
two replays of the same run disagree.

## Cleanup

The temporary root is removed on success and on every refusal, including a
missing recording (`::CleanupTest::test_temp_home_is_removed_on_both_paths`).
`temp_home` in the result names the directory that was used and is already gone
by the time the caller sees it.

## Recordings and adapters

`daythread/recordings.py` stores one redacted row per `(run, step, adapter)`.
`file`, `connector`, `mcp` and `model` are routed today (`model` through
`brief.generate`). `clock` is an accepted storage value with no producer:
`dry-run` never consults a clock recording because time is a determinism source
recorded on the run, not a step boundary. A response that still looks like a credential after redaction is
refused at write time, so replay reports `missing_recording` instead of using
it.
