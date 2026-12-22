import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from daythread import policy, runtime, taint, webhook
from daythread.cli import main
from daythread.db import connect, init_db


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


def policy_decision(run):
    rows = [step for step in run["steps"] if step["kind"] == "policy"]
    return rows[-1]["payload"]["decisions"][0]


def executed_payload(run):
    rows = [step for step in run["steps"] if step["kind"] == "executed"]
    return rows[-1]["payload"]


class TaintChainTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "daythread.db")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _propose(self, **extra):
        args = {"path": "chain.md", "content": "hi"}
        args.update(extra)
        return runtime.propose(
            self.conn, self.home, "note.write", args, intent="explain taint chain"
        )

    def test_executed_step_payload_records_taint_chain_with_source_event(self):
        taint.record(
            self.conn, "webhook", "e1", "UNTRUSTED", source_event_id="evt-1"
        )
        taint.record(
            self.conn, "connector_item", "i2", "trusted", source_event_id="evt-2"
        )
        run = self._propose(webhook_id="e1", connector_item_id="i2")
        self.assertEqual(run["state"], "pending_approval")
        approved = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(approved["state"], "completed")
        payload = executed_payload(runtime.get_run(self.conn, run["id"]))
        self.assertEqual(payload["effective_taint"], "untrusted")
        self.assertEqual(
            payload["taint_sources"], ["webhook:e1", "connector_item:i2"]
        )
        self.assertEqual(
            payload["taint_chain"],
            [
                {
                    "entity_type": "webhook",
                    "entity_id": "e1",
                    "taint": "untrusted",
                    "source_event_id": "evt-1",
                },
                {
                    "entity_type": "connector_item",
                    "entity_id": "i2",
                    "taint": "trusted",
                    "source_event_id": "evt-2",
                },
            ],
        )

    def test_proposal_decision_records_taint_chain(self):
        taint.record(
            self.conn, "webhook", "e1", "untrusted", source_event_id="evt-1"
        )
        taint.record(
            self.conn, "connector_item", "i2", "trusted", source_event_id="evt-2"
        )
        run = self._propose(webhook_id="e1", connector_item_id="i2")
        decision = policy_decision(run)
        self.assertEqual(decision["effective_taint"], "untrusted")
        self.assertEqual(
            decision["taint_sources"], ["webhook:e1", "connector_item:i2"]
        )
        self.assertEqual(
            decision["taint_chain"],
            [
                {
                    "entity_type": "webhook",
                    "entity_id": "e1",
                    "taint": "untrusted",
                    "source_event_id": "evt-1",
                },
                {
                    "entity_type": "connector_item",
                    "entity_id": "i2",
                    "taint": "trusted",
                    "source_event_id": "evt-2",
                },
            ],
        )

    def test_policy_error_decision_records_taint_chain(self):
        taint.record(
            self.conn, "webhook", "e1", "untrusted", source_event_id="evt-1"
        )
        policy.set_policy(self.conn, "external", "allow")
        self.conn.execute("DROP TABLE policy_versions")
        self.conn.commit()
        run = self._propose(webhook_id="e1")
        self.assertEqual(run["state"], "denied")
        decision = policy_decision(run)
        self.assertEqual(decision["decision"], "deny")
        self.assertIn("policy unavailable", decision["reason"])
        self.assertEqual(decision["effective_taint"], "untrusted")
        self.assertEqual(
            decision["taint_chain"],
            [
                {
                    "entity_type": "webhook",
                    "entity_id": "e1",
                    "taint": "untrusted",
                    "source_event_id": "evt-1",
                }
            ],
        )

    def test_missing_reference_has_no_chain_entry_and_stays_untrusted(self):
        taint.record(
            self.conn, "webhook", "e1", "untrusted", source_event_id="evt-1"
        )
        missing_only = self._propose(webhook_id="never-seen")
        decision = policy_decision(missing_only)
        self.assertEqual(decision["effective_taint"], "untrusted")
        self.assertTrue(decision.get("taint_missing"))
        self.assertEqual(decision["taint_chain"], [])
        approved = runtime.approve(self.conn, self.home, missing_only["id"])
        self.assertEqual(approved["state"], "completed")
        payload = executed_payload(runtime.get_run(self.conn, missing_only["id"]))
        self.assertEqual(payload["effective_taint"], "untrusted")
        self.assertTrue(payload.get("taint_missing"))
        self.assertEqual(payload["taint_chain"], [])

        mixed = self._propose(
            webhook_id="e1", connector_item_id="also-never-seen"
        )
        mixed_decision = policy_decision(mixed)
        self.assertEqual(mixed_decision["effective_taint"], "untrusted")
        self.assertTrue(mixed_decision.get("taint_missing"))
        self.assertEqual(
            mixed_decision["taint_chain"],
            [
                {
                    "entity_type": "webhook",
                    "entity_id": "e1",
                    "taint": "untrusted",
                    "source_event_id": "evt-1",
                }
            ],
        )

    def test_chain_never_contains_payload_text_or_args(self):
        sentinel = "SENTINEL-TAINT-CHAIN-MUST-NOT-LEAK"
        event = webhook.ingest(
            self.conn,
            "mail",
            {"value": [{"id": "m1", "text": sentinel}]},
            dedupe_key="m1",
        )
        run = self._propose(
            path="{}.md".format(sentinel),
            content=sentinel,
            webhook_id=event["event_id"],
        )
        self.assertEqual(run["state"], "pending_approval")
        decision = policy_decision(run)
        chain = decision["taint_chain"]
        self.assertEqual(len(chain), 1)
        self.assertEqual(
            set(chain[0]),
            {"entity_type", "entity_id", "taint", "source_event_id"},
        )
        self.assertEqual(chain[0]["entity_type"], "webhook")
        self.assertEqual(chain[0]["entity_id"], event["event_id"])
        self.assertEqual(chain[0]["taint"], "untrusted")
        self.assertEqual(chain[0]["source_event_id"], event["event_id"])
        self.assertNotIn(sentinel, json.dumps(chain))
        approved = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(approved["state"], "completed")
        payload = executed_payload(runtime.get_run(self.conn, run["id"]))
        self.assertNotIn(sentinel, json.dumps(payload["taint_chain"]))

    def test_run_show_text_and_json_expose_source_event(self):
        event = webhook.ingest(
            self.conn,
            "mail",
            {"value": [{"id": "m1", "text": "hello"}]},
            dedupe_key="m1",
        )
        taint.record(self.conn, "connector_item", "i-null", "untrusted")
        run = self._propose(
            webhook_id=event["event_id"], connector_item_id="i-null"
        )
        self.assertEqual(run["state"], "pending_approval")
        approved = runtime.approve(self.conn, self.home, run["id"])
        self.assertEqual(approved["state"], "completed")

        code, out, err = run_cli(
            ["--home", str(self.home), "run", "show", run["id"]]
        )
        self.assertEqual(code, 0, err)
        self.assertIn(
            "        chain: webhook:{} event={} taint=untrusted".format(
                event["event_id"], event["event_id"]
            ),
            out,
        )
        self.assertIn(
            "        chain: connector_item:i-null event=- taint=untrusted", out
        )
        self.assertLess(
            out.index("chain: webhook:"), out.index("chain: connector_item:i-null")
        )

        alias_code, alias_out, alias_err = run_cli(
            ["--home", str(self.home), "show", run["id"]]
        )
        self.assertEqual(alias_code, 0, alias_err)
        self.assertIn("chain: webhook:{} event=".format(event["event_id"]), alias_out)

        for argv in (["run", "show"], ["show"]):
            code, jout, jerr = run_cli(
                ["--home", str(self.home), "--json"] + argv + [run["id"]]
            )
            self.assertEqual(code, 0, jerr)
            shown = json.loads(jout)
            payload = executed_payload(shown)
            self.assertEqual(
                payload["taint_chain"],
                [
                    {
                        "entity_type": "webhook",
                        "entity_id": event["event_id"],
                        "taint": "untrusted",
                        "source_event_id": event["event_id"],
                    },
                    {
                        "entity_type": "connector_item",
                        "entity_id": "i-null",
                        "taint": "untrusted",
                        "source_event_id": None,
                    },
                ],
            )

    def test_clean_executed_step_has_no_taint_chain_key(self):
        run = self._propose()
        self.assertEqual(run["state"], "completed")
        decision = policy_decision(run)
        self.assertNotIn("taint_chain", decision)
        payload = executed_payload(run)
        self.assertNotIn("taint_chain", payload)
        self.assertEqual(payload["effective_taint"], "trusted")
        self.assertEqual(payload["taint_sources"], [])

        code, out, err = run_cli(
            ["--home", str(self.home), "run", "show", run["id"]]
        )
        self.assertEqual(code, 0, err)
        self.assertNotIn("chain:", out)
        code, jout, jerr = run_cli(
            ["--home", str(self.home), "--json", "run", "show", run["id"]]
        )
        self.assertEqual(code, 0, jerr)
        self.assertNotIn("taint_chain", jout)


if __name__ == "__main__":
    unittest.main()
