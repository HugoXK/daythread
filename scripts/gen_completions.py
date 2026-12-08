#!/usr/bin/env python3
"""Write the committed shell completions from the argparse parser (#123 S2).

Usage:
    python scripts/gen_completions.py [--out docs/completions]

Without ``--out`` the bash script goes to stdout, which is what
``dt completion bash`` prints after the same rendering.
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
    parser.add_argument("--out", default=None, help="directory for dt.bash/zsh/fish")
    args = parser.parse_args(argv)
    cli = build_parser()
    rendered = {
        "dt.{}".format(shell): cli_meta.render_completion(cli, shell)
        for shell in cli_meta.SHELLS
    }
    if args.out is None:
        sys.stdout.write(rendered["dt.bash"])
        return 0
    target = Path(args.out)
    target.mkdir(parents=True, exist_ok=True)
    for name, text in sorted(rendered.items()):
        (target / name).write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
