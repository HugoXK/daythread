"""Property: the ledger chain verifies for any sequence and any tamper index.

Family 1 of the 125a slice: an arbitrary sequence of ``append_step`` calls
verifies with dense sequence numbers and intact ``prev_hash`` links, and
mutating the payload, the hash, or the ``prev_hash`` of *any* step makes
``verify_run`` fail and name that step.

Red-first target: weaken the hash comparison in ``daythread/ledger.py``.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from daythread.db import connect, init_db, utc_now
from daythread.ledger import append_step, get_steps, verify_run

from .runner import cases

KINDS = ("proposed", "approved", "executed", "undo")
WORDS = ("", "a", "ab", "b-c", "d_e", "x" * 7)
TAMPER_MODES = ("payload", "hash", "prev_hash")


class LedgerPropertyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.conn = connect(self.home / "db.sqlite")
        init_db(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def _build(self, rng):
        run_id = uuid4().hex
        now = utc_now()
        self.conn.execute(
            "INSERT INTO runs(id, intent, tool, args, state, risk, decision, created_at, updated_at)"
            " VALUES(?, 'x', 'note.write', '{}', 'completed', 'write', 'allow', ?, ?)",
            (run_id, now, now),
        )
        self.conn.commit()
        steps = []
        for _ in range(rng.randint(0, 8)):
            payload = {"n": rng.randint(0, 5), "s": rng.choice(WORDS)}
            steps.append(append_step(self.conn, run_id, rng.choice(KINDS), payload))
        return run_id, steps

    def test_any_sequence_verifies(self):
        for label, rng in cases("chain"):
            run_id, steps = self._build(rng)
            with self.subTest(label):
                ok, errors = verify_run(self.conn, run_id)
                self.assertTrue(ok, "{}: chain did not verify: {}".format(label, errors))
                stored = get_steps(self.conn, run_id)
                self.assertEqual(
                    list(range(len(stored))),
                    [step["seq"] for step in stored],
                    "{}: sequence numbers are not dense".format(label),
                )
                previous = ""
                for step in steps:
                    self.assertEqual(previous, step["prev_hash"], label)
                    previous = step["hash"]

    def test_any_tampered_index_is_detected(self):
        for label, rng in cases("tamper"):
            run_id, steps = self._build(rng)
            if not steps:
                continue
            index = rng.randrange(len(steps))
            mode = rng.choice(TAMPER_MODES)
            column, value = {
                "payload": ("payload", '{"n": 999, "s": "tampered"}'),
                "hash": ("hash", "0" * 64),
                "prev_hash": ("prev_hash", "deadbeef"),
            }[mode]
            self.conn.execute(
                "UPDATE run_steps SET {} = ? WHERE run_id = ? AND seq = ?".format(column),
                (value, run_id, index),
            )
            self.conn.commit()
            ok, errors = verify_run(self.conn, run_id)
            target = "{} mode={} step={}".format(label, mode, index)
            with self.subTest(target):
                self.assertFalse(ok, "{}: tamper was not detected".format(target))
                seen = [int(error.split(":")[0].split()[1]) for error in errors]
                self.assertIn(index, seen, "{}: errors {} name another step".format(target, errors))
                self.assertTrue(
                    set(seen) <= {index, index + 1},
                    "{}: errors {} blame steps outside the tampered one".format(target, errors),
                )


if __name__ == "__main__":
    unittest.main()
