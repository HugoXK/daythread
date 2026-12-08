#!/usr/bin/env python3
"""Write docs/man/dt.1 from the argparse parser (#123 S2).

Usage:
    python scripts/gen_man.py [--out docs/man]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from daythread import cli_meta  # noqa: E402
from daythread.cli import build_parser  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=None, help="directory for dt.1")
    args = parser.parse_args(argv)
    text = cli_meta.render_man(build_parser())
    if args.out is None:
        sys.stdout.write(text)
        return 0
    target = Path(args.out)
    target.mkdir(parents=True, exist_ok=True)
    (target / "dt.1").write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
