"""`dt demo` is documented as safe to re-run; assert that it really is."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace

from daythread import cli
from daythread.db import connect, init_db


class DemoIdempotencyTest(unittest.TestCase):
    def test_running_demo_twice_does_not_duplicate_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            conn = connect(home / "db.sqlite")
            init_db(conn)
            args = SimpleNamespace(as_json=True)
            counts = []
            for _ in range(2):
                with redirect_stdout(io.StringIO()) as output:
                    cli._demo(conn, home, args)
                payload = json.loads(output.getvalue())
                self.assertIn("brief", payload)
                counts.append(
                    tuple(
                        conn.execute(
                            "SELECT COUNT(*) FROM {}".format(table)
                        ).fetchone()[0]
                        for table in ("facts", "tasks", "runs")
                    )
                )
            self.assertEqual(counts[0], counts[1])
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM facts").fetchone()[0], 5
            )
            conn.close()


if __name__ == "__main__":
    unittest.main()
