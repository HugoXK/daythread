"""Durable waits and human tasks (#60).

Before this card a plan could not wait: every step ran immediately, so "wait
until 9:00", "wait for the user to confirm" and "resume after a meeting" had no
honest implementation.  These tests pin the promises the feature makes: a wait
survives a restart, a due timer wakes a run exactly once under the existing
lease/fencing claim, lateness is recorded instead of hidden, a human answer is
untrusted input validated against its schema, an answer cannot approve a run,
and a task that expires ends the run deterministically.
"""

import http.client
import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from daythread import human, inbox, migrations, obs, runtime, scheduler, timers, ui
from daythread.cli import main
from daythread.db import connect, init_db
from daythread.errors import ValidationError
from daythread.ledger import get_steps
from daythread.server import ApiServer, _openapi

UTC = timezone.utc


def _at(*args):
    return datetime(*args, tzinfo=UTC)


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


def _plan(*extra):
    steps = [
        {
            "id": "s1",
            "tool": "wait.until",
            "args": {"at": "2031-12-10T09:00:00+08:00"},
        },
        {"id": "s2", "tool": "task.list", "args": {}, "depends_on": ["s1"]},
    ]
    steps.extend(extra)
    return steps


def _human_plan(**args):
    payload = {
        "prompt": "Ship the draft?",
        "schema": {
            "type": "object",
            "properties": {"ok": {"type": "boolean"}, "note": {"type": "string"}},
            "required": ["ok"],
        },
        "expires_in": "30m",
    }
    payload.update(args)
    return [
        {"id": "s1", "tool": "human.input", "args": payload},
        {"id": "s2", "tool": "task.list", "args": {}, "depends_on": ["s1"]},
    ]


def _actions(conn, action):
    return obs.audit_history(conn, limit=200, action=action)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        # The CLI and the API resolve their store as <home>/daythread.db, so the
        # fixture must use that name for a command and a direct connection to
        # see the same rows.
        self.db_path = self.home / "daythread.db"
        self.conn = connect(self.db_path)
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def propose(self, steps):
        return runtime.propose_plan(self.conn, self.home, steps)


class ParseAtTest(unittest.TestCase):
    def test_a_naive_timestamp_is_refused_instead_of_guessed(self):
        with self.assertRaises(ValidationError):
            timers.parse_at("2031-12-10T09:00:00")

    def test_an_iso_timestamp_with_an_offset_is_the_same_instant_everywhere(self):
        moment = timers.parse_at("2031-12-10T09:00:00+08:00")
        self.assertEqual(moment, _at(2031, 12, 10, 1, 0, 0))
        self.assertEqual(timers.parse_at("2031-12-10T01:00:00Z"), moment)

    def test_a_dst_fall_back_hour_names_two_different_instants(self):
        """01:30 happens twice on 2026-11-01 in New York; the offset decides."""
        ny = ZoneInfo("America/New_York")
        first = datetime(2026, 11, 1, 1, 30, tzinfo=ny)
        second = first.replace(fold=1)
        first_utc = timers.parse_at(first.isoformat())
        second_utc = timers.parse_at(second.isoformat())
        self.assertEqual((second_utc - first_utc), timedelta(hours=1))
        self.assertEqual(first_utc.hour, 5)
        self.assertEqual(second_utc.hour, 6)

    def test_a_local_nine_am_across_a_dst_change_moves_by_one_utc_hour(self):
        ny = ZoneInfo("America/New_York")
        before = datetime(2026, 11, 1, 9, 0, tzinfo=ny)
        after = datetime(2026, 3, 8, 9, 0, tzinfo=ny)
        # Winter is UTC-5, summer UTC-4: the UTC hour moves, the local hour does
        # not, which is exactly why the timestamp carries its offset.
        self.assertEqual(timers.parse_at(before.isoformat()).hour, 14)
        self.assertEqual(timers.parse_at(after.isoformat()).hour, 13)

    def test_a_missing_or_malformed_at_is_a_validation_error(self):
        for value in (None, "", "tomorrow", "2026-13-40T09:00:00+00:00"):
            with self.subTest(value=value):
                with self.assertRaises(ValidationError):
                    timers.parse_at(value)


class WaitTimerTest(Base):
    def test_a_future_wait_suspends_the_run_and_keeps_its_checkpoint(self):
        run = self.propose(_plan())
        self.assertEqual(run["state"], "waiting")
        stored = runtime.get_run(self.conn, run["id"])
        self.assertEqual(stored["wake_at"], "2031-12-10T01:00:00+00:00")
        self.assertIsNone(stored["lease_owner"])
        kinds = [step["kind"] for step in get_steps(self.conn, run["id"])]
        self.assertIn("run.waiting", kinds)
        self.assertNotIn("step.started", kinds)
        self.assertEqual(timers.count_waiting(self.conn), 1)

    def test_a_due_wait_fires_inline_and_the_rest_of_the_plan_runs(self):
        run = self.propose(
            [
                {"id": "s1", "tool": "wait.until",
                 "args": {"at": "2026-12-01T00:00:00+00:00"}},
                {"id": "s2", "tool": "task.list", "args": {}, "depends_on": ["s1"]},
            ]
        )
        self.assertEqual(run["state"], "completed")
        kinds = [step["kind"] for step in get_steps(self.conn, run["id"])]
        self.assertIn("run.waited", kinds)
        self.assertNotIn("run.waiting", kinds)

    def test_a_restart_keeps_a_waiting_run_waiting(self):
        run = self.propose(_plan())
        self.conn.close()
        self.conn = connect(self.db_path)
        init_db(self.conn)
        self.assertEqual(
            [item["id"] for item in timers.waiting_runs(self.conn)], [run["id"]]
        )
        early = timers.wake_due(self.conn, self.home, now=_at(2031, 12, 10, 0, 30))
        self.assertEqual(early, [])
        self.assertEqual(timers.count_waiting(self.conn), 1)

    def test_a_due_wake_completes_the_run_and_records_lateness(self):
        run = self.propose(_plan())
        woken = timers.wake_due(
            self.conn, self.home, now=_at(2031, 12, 10, 1, 5)
        )
        self.assertEqual([item["id"] for item in woken], [run["id"]])
        self.assertEqual(woken[0]["late_by_seconds"], 300)
        self.assertEqual(woken[0]["state"], "completed")
        wake = next(
            step for step in get_steps(self.conn, run["id"])
            if step["kind"] == "run.woken"
        )
        self.assertEqual(wake["payload"]["late_by_seconds"], 300)
        self.assertEqual(timers.count_waiting(self.conn), 0)

    def test_waking_twice_executes_the_step_once(self):
        run = self.propose(_plan())
        moment = _at(2031, 12, 10, 1, 5)
        self.assertEqual(len(timers.wake_due(self.conn, self.home, now=moment)), 1)
        self.assertEqual(timers.wake_due(self.conn, self.home, now=moment), [])
        kinds = [step["kind"] for step in get_steps(self.conn, run["id"])]
        self.assertEqual(kinds.count("run.woken"), 1)
        self.assertEqual(kinds.count("plan.completed"), 1)

    def test_a_manual_wake_fires_before_the_timer_with_the_early_delta(self):
        run = self.propose(_plan())
        result = timers.wake_run(self.conn, self.home, run["id"], manual=True)
        self.assertEqual(result["state"], "completed")
        self.assertTrue(result["manual"])
        wake = next(
            step for step in get_steps(self.conn, run["id"])
            if step["kind"] == "run.woken"
        )
        self.assertTrue(wake["payload"]["manual"])
        self.assertGreater(wake["payload"]["early_by_seconds"], 0)

    def test_waking_a_run_that_is_not_waiting_is_a_conflict(self):
        run = self.propose(
            [{"id": "s1", "tool": "task.list", "args": {}}]
        )
        with self.assertRaises(Exception) as caught:
            timers.wake_run(self.conn, self.home, run["id"], manual=True)
        self.assertEqual(getattr(caught.exception, "code", ""), "conflict")

    def test_a_clock_that_moved_back_does_not_fire_early_and_is_audited(self):
        run = self.propose(_plan())
        # The run's last write is stamped in the future of the waking clock, as
        # happens when the machine's clock is corrected backwards. The wait is
        # still cleared (a human asked for it), and the anomaly is on the record
        # instead of being silently trusted.
        self.conn.execute(
            "UPDATE runs SET updated_at = ? WHERE id = ?",
            (_at(2031, 12, 10, 2, 0).isoformat(), run["id"]),
        )
        self.conn.commit()
        timers.wake_run(
            self.conn, self.home, run["id"], now=_at(2031, 12, 10, 1, 1), manual=True
        )
        actions = [row["action"] for row in obs.audit_history(self.conn, limit=200)]
        self.assertIn("run.clock_anomaly", actions)

    def test_the_waiting_gauge_and_audit_follow_the_state(self):
        run = self.propose(_plan())
        self.assertEqual(runtime.get_run(self.conn, run["id"])["state"], "waiting")
        self.assertEqual(obs.snapshot(self.conn)["runtime.waiting_runs"], 1.0)
        self.assertEqual(len(_actions(self.conn, "run.waiting")), 1)
        timers.wake_due(self.conn, self.home, now=_at(2031, 12, 10, 1, 5))
        self.assertEqual(obs.snapshot(self.conn)["runtime.waiting_runs"], 0.0)
        self.assertGreaterEqual(obs.snapshot(self.conn)["runtime.wakeups"], 1.0)
        self.assertEqual(len(_actions(self.conn, "run.woken")), 1)
        self.assertEqual(len(_actions(self.conn, "run.waiting")), 1)

    def test_waiting_runs_are_listed_with_their_wake_time(self):
        run = self.propose(_plan())
        waiting = timers.waiting_runs(self.conn)
        self.assertEqual(waiting[0]["id"], run["id"])
        self.assertEqual(waiting[0]["wake_reason"], "wait_until")
        self.assertEqual(waiting[0]["waiting_on"]["step"], "s1")


class ConcurrentWakeTest(Base):
    def test_two_connections_wake_the_same_run_exactly_once(self):
        run = self.propose(_plan())
        moment = _at(2031, 12, 10, 1, 5)
        barrier = threading.Barrier(2)
        results = []
        lock = threading.Lock()

        def worker():
            conn = connect(self.db_path)
            init_db(conn)
            try:
                barrier.wait(timeout=5)
                woken = timers.wake_due(conn, self.home, now=moment)
                with lock:
                    results.append(woken)
            finally:
                conn.close()

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        winners = [item for batch in results for item in batch]
        self.assertEqual(len(winners), 1, results)
        kinds = [step["kind"] for step in get_steps(self.conn, run["id"])]
        self.assertEqual(kinds.count("run.woken"), 1)
        self.assertEqual(kinds.count("plan.completed"), 1)
        self.assertEqual(runtime.get_run(self.conn, run["id"])["state"], "completed")


class HumanTaskTest(Base):
    def _waiting(self, **args):
        run = self.propose(_human_plan(**args))
        self.assertEqual(run["state"], "waiting")
        task = human.pending(self.conn)[0]
        return run, task

    def test_a_human_step_records_the_task_before_the_run_suspends(self):
        run, task = self._waiting()
        self.assertEqual(task["run_id"], run["id"])
        self.assertEqual(task["step_id"], "s1")
        self.assertEqual(task["prompt"], "Ship the draft?")
        self.assertEqual(task["assignee"], "user")
        self.assertEqual(task["status"], "pending")
        stored = runtime.get_run(self.conn, run["id"])
        self.assertEqual(stored["waiting_on"]["human_task"], task["id"])
        self.assertIsNotNone(stored["wake_at"])
        self.assertEqual(obs.snapshot(self.conn)["human_tasks.pending"], 1.0)

    def test_an_answer_is_schema_validated_field_by_field(self):
        _, task = self._waiting()
        cases = (
            ({}, "missing required"),
            ({"ok": "yes"}, "must be a boolean"),
            ({"ok": True, "extra": 1}, "unexpected key"),
            ({"ok": True, "note": 5}, "must be a string"),
        )
        for response, expected in cases:
            with self.subTest(response=response):
                with self.assertRaises(ValidationError) as caught:
                    human.answer(self.conn, task["id"], response)
                self.assertIn(expected, str(caught.exception))
        self.assertEqual(human.get(self.conn, task["id"])["status"], "pending")

    def test_an_enum_and_a_length_bound_are_enforced(self):
        schema = {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["draft", "send"]},
                "note": {"type": "string", "maxLength": 3},
            },
            "required": ["mode"],
        }
        run = self.propose(
            [{"id": "s1", "tool": "human.input",
              "args": {"prompt": "mode?", "schema": schema}}]
        )
        task = human.pending(self.conn)[0]
        with self.assertRaises(ValidationError):
            human.answer(self.conn, task["id"], {"mode": "later"})
        with self.assertRaises(ValidationError):
            human.answer(self.conn, task["id"], {"mode": "send", "note": "toolong"})
        self.assertEqual(human.get(self.conn, task["id"])["status"], "pending")
        self.assertEqual(run["state"], "waiting")

    def test_only_the_assignee_may_answer(self):
        _, task = self._waiting(assignee="device:laptop")
        with self.assertRaises(Exception) as caught:
            human.answer(self.conn, task["id"], {"ok": True}, actor="user")
        self.assertEqual(getattr(caught.exception, "code", ""), "policy_denied")
        human.answer(self.conn, task["id"], {"ok": True}, actor="device:laptop")

    def test_an_answer_resumes_the_run_and_keeps_the_value_out_of_the_ledger(self):
        run, task = self._waiting()
        answered = human.answer(self.conn, task["id"], {"ok": True, "note": "ship"})
        self.assertEqual(answered["status"], "answered")
        self.assertTrue(answered["due"])
        woken = timers.wake_due(self.conn, self.home, now=datetime.now(UTC))
        self.assertEqual([item["id"] for item in woken], [run["id"]])
        stored = runtime.get_run(self.conn, run["id"])
        self.assertEqual(stored["state"], "completed")
        ledger_text = json.dumps(get_steps(self.conn, run["id"]))
        self.assertNotIn("ship", ledger_text)
        audit_text = json.dumps(obs.audit_history(self.conn, limit=200))
        self.assertNotIn("ship", audit_text)
        answered_rows = _actions(self.conn, "human_task.answered")
        detail = json.loads(answered_rows[0]["detail"])
        self.assertEqual(detail["keys"], ["note", "ok"])

    def test_answering_twice_is_a_conflict(self):
        _, task = self._waiting()
        human.answer(self.conn, task["id"], {"ok": True})
        with self.assertRaises(Exception) as caught:
            human.answer(self.conn, task["id"], {"ok": False})
        self.assertEqual(getattr(caught.exception, "code", ""), "conflict")

    def test_an_expired_task_times_the_run_out_deterministically(self):
        run, task = self._waiting()
        later = datetime.fromisoformat(run["wake_at"]) + timedelta(minutes=1)
        self.assertEqual(timers.wake_due(self.conn, self.home, now=later), [])
        self.assertEqual(human.get(self.conn, task["id"])["status"], "timed_out")
        stored = runtime.get_run(self.conn, run["id"])
        self.assertEqual(stored["state"], "timed_out")
        self.assertIn("human_task_timed_out", stored["error"])
        self.assertEqual(obs.snapshot(self.conn)["human_tasks.expired"], 1.0)
        self.assertEqual(len(_actions(self.conn, "human_task.expired")), 1)
        kinds = [step["kind"] for step in get_steps(self.conn, run["id"])]
        self.assertIn("run.timed_out", kinds)
        with self.assertRaises(Exception) as caught:
            human.answer(self.conn, task["id"], {"ok": True})
        self.assertEqual(getattr(caught.exception, "code", ""), "conflict")
        # A timeout is terminal: resuming it would re-ask a question nobody
        # answered and could sit waiting forever a second time.
        with self.assertRaises(ValueError):
            runtime.resume_run(self.conn, self.home, run["id"])

    def test_an_answer_never_approves_a_run(self):
        # A step the policy gate asks a human to approve stays behind that gate:
        # answering a durable question is not an approval, and `human.answer`
        # cannot reach a run that is not waiting on a task.
        run = self.propose(
            [
                {"id": "s1", "tool": "message.send",
                 "args": {"to": "maya@example.com", "subject": "Deck", "body": "hi"}},
            ]
        )
        self.assertEqual(run["state"], "pending_approval")
        self.assertEqual(human.pending(self.conn), [])
        self.assertEqual(timers.count_waiting(self.conn), 0)
        with self.assertRaises(Exception) as caught:
            human.answer(self.conn, human.task_id_for(run["id"], "s1"), {"ok": True})
        self.assertEqual(getattr(caught.exception, "code", ""), "not_found")
        self.assertEqual(runtime.get_run(self.conn, run["id"])["state"], "pending_approval")

    def test_the_task_id_is_deterministic_for_one_step(self):
        run = self.propose(_human_plan())
        first = human.pending(self.conn)[0]["id"]
        self.assertEqual(first, human.task_id_for(run["id"], "s1"))
        again = human.create(
            self.conn, run["id"], "s1", {"prompt": "Ship the draft?"}
        )
        self.assertEqual(again["id"], first)

    def test_a_step_without_a_schema_accepts_a_free_form_object(self):
        run = self.propose(
            [{"id": "s1", "tool": "human.input", "args": {"prompt": "How did it go?"}}]
        )
        self.assertEqual(run["state"], "waiting")
        task = human.pending(self.conn)[0]
        human.answer(self.conn, task["id"], {"note": "fine", "score": 3})
        timers.wake_due(self.conn, self.home, now=datetime.now(UTC))
        self.assertEqual(runtime.get_run(self.conn, run["id"])["state"], "completed")
        consumed = next(
            step for step in get_steps(self.conn, run["id"])
            if step["kind"] == "human_task.consumed"
        )
        self.assertEqual(consumed["payload"]["keys"], ["note", "score"])


class SchedulerWakeTest(Base):
    def test_a_tick_wakes_a_due_run_and_reports_it(self):
        run = self.propose(_plan())
        result = scheduler.tick(
            self.conn, self.home, "maintenance", now=_at(2031, 12, 10, 1, 5)
        )
        self.assertEqual(result["wakeups"], 1)
        self.assertEqual(result["human_tasks_expired"], 0)
        self.assertIn(result["detail"]["wakeups"], (1,))
        self.assertEqual(runtime.get_run(self.conn, run["id"])["state"], "completed")

    def test_a_tick_does_not_wake_a_run_before_its_timer(self):
        run = self.propose(_plan())
        result = scheduler.tick(
            self.conn, self.home, "maintenance", now=_at(2031, 12, 10, 0, 30)
        )
        self.assertEqual(result["wakeups"], 0)
        self.assertEqual(runtime.get_run(self.conn, run["id"])["state"], "waiting")


class HumanTaskApiTest(Base):
    def setUp(self):
        super().setUp()
        self.conn.close()
        self.server = ApiServer(self.home, self.db_path, port=0).start()
        self.token = self.server.token

    def tearDown(self):
        self.server.stop()
        super().tearDown()

    def _request(self, method, path, body=None, token=True):
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.port, timeout=15
        )
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer {}".format(self.token)
        payload = json.dumps(body) if body is not None else None
        connection.request(method, path, body=payload, headers=headers)
        response = connection.getresponse()
        raw = response.read().decode("utf-8")
        connection.close()
        return response.status, (json.loads(raw) if raw else {})

    def _seed(self):
        conn = connect(self.db_path)
        try:
            run = runtime.propose_plan(conn, self.home, _human_plan())
            task = human.pending(conn)[0]
        finally:
            conn.close()
        return run, task

    def test_the_task_list_requires_the_bearer_token(self):
        status, payload = self._request("GET", "/v1/human_tasks", token=False)
        self.assertEqual(status, 401)
        self.assertEqual(payload["code"], "unauthorized")

    def test_the_task_list_shows_pending_tasks_and_the_count(self):
        _run, task = self._seed()
        status, payload = self._request("GET", "/v1/human_tasks?status=pending")
        self.assertEqual(status, 200)
        self.assertEqual(payload["pending"], 1)
        self.assertEqual(payload["tasks"][0]["id"], task["id"])

    def test_answering_over_the_api_resumes_the_run_in_the_same_request(self):
        run, task = self._seed()
        status, payload = self._request(
            "POST",
            "/v1/human_tasks/{}/answer".format(task["id"]),
            {"response": {"ok": True, "note": "send it"}},
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["task"]["status"], "answered")
        self.assertEqual(payload["run"]["state"], "completed")

    def test_a_bad_answer_is_a_400_and_leaves_the_task_pending(self):
        _run, task = self._seed()
        status, payload = self._request(
            "POST",
            "/v1/human_tasks/{}/answer".format(task["id"]),
            {"response": {"ok": "yes"}},
        )
        self.assertEqual(status, 400)
        self.assertEqual(payload["code"], "validation_error")
        status, listing = self._request("GET", "/v1/human_tasks?status=pending")
        self.assertEqual(listing["pending"], 1)

    def test_answering_twice_is_a_409(self):
        _run, task = self._seed()
        url = "/v1/human_tasks/{}/answer".format(task["id"])
        self.assertEqual(
            self._request("POST", url, {"response": {"ok": True}})[0], 200
        )
        status, payload = self._request("POST", url, {"response": {"ok": False}})
        self.assertEqual(status, 409)
        self.assertEqual(payload["code"], "conflict")

    def test_waking_a_run_over_the_api_refuses_a_pending_question(self):
        run, task = self._seed()
        url = "/v1/runs/{}/wake".format(run["id"])
        status, payload = self._request("POST", url)
        # A human wait is not a timer: waking it would clear the question, so
        # the API answers with the same conflict the CLI does.
        self.assertEqual(status, 409)
        self.assertEqual(payload["code"], "conflict")
        self.assertTrue(
            "dt human answer" in str(payload.get("error") or payload),
            payload,
        )
        conn = connect(self.db_path)
        try:
            self.assertEqual(human.get(conn, task["id"])["status"], "pending")
        finally:
            conn.close()
        status, _payload = self._request("POST", url)
        self.assertEqual(status, 409)

    def test_the_openapi_document_names_the_new_endpoints(self):
        paths = _openapi()["paths"]
        for path in (
            "/v1/human_tasks",
            "/v1/human_tasks/{id}",
            "/v1/human_tasks/{id}/answer",
            "/v1/runs/{id}/wake",
        ):
            self.assertIn(path, paths)


class HumanTaskCliTest(Base):
    def setUp(self):
        super().setUp()
        self.home_arg = str(self.home)

    def test_the_cli_lists_answers_and_reports_the_run(self):
        run = self.propose(_human_plan())
        code, out, _ = run_cli(["--home", self.home_arg, "human", "list"])
        self.assertEqual(code, 0)
        self.assertIn("pending", out)
        self.assertIn("Ship the draft?", out)
        code, out, _ = run_cli(
            ["--home", self.home_arg, "runs", "--waiting"]
        )
        self.assertEqual(code, 0)
        self.assertIn(run["id"][:8], out)
        task = human.pending(self.conn)[0]
        code, out, _ = run_cli(
            [
                "--home",
                self.home_arg,
                "human",
                "answer",
                task["id"],
                "--response",
                '{"ok": true}',
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("answered", out)
        self.assertEqual(runtime.get_run(self.conn, run["id"])["state"], "completed")

    def test_the_cli_refuses_an_answer_without_a_response(self):
        _run = self.propose(_human_plan())
        task = human.pending(self.conn)[0]
        code, _out, err = run_cli(
            ["--home", self.home_arg, "human", "answer", task["id"]]
        )
        self.assertNotEqual(code, 0)
        self.assertIn("--response", err)

    def test_run_wake_refuses_to_clear_a_question_that_is_still_pending(self):
        run = self.propose(_human_plan())
        task = human.pending(self.conn)[0]
        code, _out, err = run_cli(["--home", self.home_arg, "run", "wake", run["id"]])
        self.assertNotEqual(code, 0)
        self.assertIn("dt human answer", err)
        self.assertEqual(human.get(self.conn, task["id"])["status"], "pending")
        self.assertEqual(runtime.get_run(self.conn, run["id"])["state"], "waiting")

    def test_run_wake_over_the_cli_reports_the_new_state(self):
        run = self.propose(_plan())
        code, out, _ = run_cli(
            ["--home", self.home_arg, "run", "wake", run["id"]]
        )
        self.assertEqual(code, 0)
        self.assertIn("completed", out)


class UnresumableQuestionTest(HumanTaskTest):
    def test_a_question_that_already_timed_out_ends_the_run_instead_of_looping(self):
        run, task = self._waiting()
        # The state a resume used to inherit: the question is closed but the run
        # still points at it. Without the wait-step failure going through
        # ``_fail_run`` the run stays leased and every resume fails the same way.
        self.conn.execute(
            "UPDATE human_tasks SET status = 'timed_out' WHERE id = ?", (task["id"],)
        )
        self.conn.execute(
            "UPDATE runs SET state = 'paused' WHERE id = ?", (run["id"],)
        )
        self.conn.commit()
        resumed = runtime.resume_run(self.conn, self.home, run["id"])
        self.assertEqual(resumed["state"], "failed")
        self.assertIn("already timed out", resumed["error"])
        self.assertIsNone(resumed["lease_owner"])
        kinds = [step["kind"] for step in get_steps(self.conn, run["id"])]
        self.assertIn("run.failed", kinds)


class InboxTest(Base):
    def test_a_pending_task_appears_in_the_queue_and_the_today_counts(self):
        self.propose(_human_plan())
        items = inbox.collect(self.conn)
        task_items = [item for item in items if item["kind"] == "human_task"]
        self.assertEqual(len(task_items), 1)
        self.assertEqual(task_items[0]["cta"], "Answer")
        self.assertEqual(task_items[0]["href"], "/ui/questions/" + task_items[0]["id"])
        view = ui.today_view(self.conn)
        self.assertEqual(view["inbox_counts"]["human_task"], 1)

    def test_an_answered_task_leaves_the_queue(self):
        _run = self.propose(_human_plan())
        task = human.pending(self.conn)[0]
        human.answer(self.conn, task["id"], {"ok": True})
        self.assertEqual(
            [item for item in inbox.collect(self.conn) if item["kind"] == "human_task"],
            [],
        )


class MigrationAndDocsContractTest(Base):
    def test_the_schema_carries_the_wait_columns_and_the_task_table(self):
        self.assertEqual(migrations.LATEST_VERSION, 63)
        columns = {
            row["name"]
            for row in self.conn.execute("PRAGMA table_info(runs)").fetchall()
        }
        self.assertTrue({"wake_at", "waiting_on", "wait_reason"} <= columns)
        tables = {
            row["name"]
            for row in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        self.assertIn("human_tasks", tables)

    def test_the_docs_name_the_commands_and_the_schema(self):
        root = Path(__file__).resolve().parents[1]
        cli_doc = (root / "docs" / "CLI.md").read_text(encoding="utf-8")
        for snippet in (
            "dt runs --waiting",
            "dt run wake <id>",
            "dt human list",
            "dt human answer <id>",
            "human_tasks",
        ):
            self.assertIn(snippet, cli_doc)
        api_doc = (root / "docs" / "API.md").read_text(encoding="utf-8")
        self.assertIn("/v1/human_tasks", api_doc)
        self.assertIn("/v1/runs/{id}/wake", api_doc)

    def test_the_wait_tools_are_registered_and_refuse_direct_execution(self):
        from daythread import tools

        for name in timers.WAIT_TOOLS:
            spec = tools.get_tool(name)
            self.assertEqual(spec.risk, "read")
            self.assertFalse(spec.network)
            with self.assertRaises(ValidationError):
                spec.handler(None, {})
