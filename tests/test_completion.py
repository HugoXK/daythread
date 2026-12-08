"""Generated shell completions (#123): parser-derived, inert, and drift-free."""

import argparse
import io
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from daythread import completion
from daythread.cli import build_parser, main


def run_cli(argv):
    out = io.StringIO()
    with redirect_stdout(out):
        code = main(argv)
    return code, out.getvalue()


class CompletionTest(unittest.TestCase):
    def setUp(self):
        self.parser = build_parser()
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def test_every_shell_renders_a_script(self):
        for shell, marker in (
            ("bash", "complete -o default -F _dt_complete dt"),
            ("zsh", "_dt_complete \"$@\""),
            ("fish", "complete -c dt -f -a '(__dt_candidates)'"),
        ):
            script = completion.render(shell, self.parser)
            self.assertIn(marker, script)
            self.assertTrue(script.endswith("\n"))

    def test_render_is_deterministic(self):
        first = completion.render("bash", self.parser)
        second = completion.render("bash", self.parser)
        self.assertEqual(first, second)

    def test_unknown_shell_is_refused(self):
        with self.assertRaises(ValueError) as caught:
            completion.render("tcsh", self.parser)
        self.assertIn("bash, zsh, or fish", str(caught.exception))

    def test_each_shell_walks_to_a_node_before_completing(self):
        self.assertIn(
            '_dt_is_node "$candidate" || break', completion.render("bash", self.parser)
        )
        self.assertIn(
            '_dt_is_node "$candidate" || break', completion.render("zsh", self.parser)
        )
        self.assertIn(
            '__dt_is_node "$candidate"; or break',
            completion.render("fish", self.parser),
        )

    def test_nested_commands_carry_their_flags(self):
        script = completion.render("bash", self.parser)
        self.assertIn('"task create") opts="--due --help --title -h"', script)
        self.assertIn('"completion") opts="--help -h bash fish zsh"', script)

    def test_the_cli_prints_a_script_and_touches_no_home(self):
        home = Path(self.tmp.name) / "absent"
        code, out = run_cli(
            ["--home", str(home), "completion", "zsh"]
        )
        self.assertEqual(code, 0)
        self.assertIn("#compdef dt", out)
        self.assertFalse(home.exists(), "completion must not create the home")

    def test_an_unknown_shell_exits_usage(self):
        with self.assertRaises(SystemExit) as caught:
            main(["completion", "tcsh"])
        self.assertEqual(caught.exception.code, 2)

    def test_every_subcommand_appears_as_a_case(self):
        script = completion.render("bash", self.parser)

        def walk(parser: argparse.ArgumentParser, path=()):
            for action in parser._actions:
                if isinstance(action, argparse._SubParsersAction):
                    for name, sub in action.choices.items():
                        yield path + (name,)
                        yield from walk(sub, path + (name,))

        paths = list(walk(self.parser))
        self.assertGreater(len(paths), 20)
        for path in paths:
            self.assertIn('"{}")'.format(" ".join(path)), script, path)


@unittest.skipUnless(shutil.which("bash"), "bash is not installed")
class BashCompletionTest(unittest.TestCase):
    """Drive the generated function the way bash reads a real command line."""

    def _candidates(self, words, word_index):
        script = completion.render("bash", build_parser())
        path = Path(tempfile.mkdtemp()) / "dt.bash"
        path.write_text(script, encoding="utf-8")
        program = textwrap.dedent(
            """
            source "{script}"
            COMP_WORDS=({words})
            COMP_CWORD={index}
            _dt_complete
            printf '%s\\n' "${{COMPREPLY[@]}}"
            """
        ).format(script=path, words=" ".join(words), index=word_index)
        proc = subprocess.run(
            ["bash", "-c", program], capture_output=True, text=True
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return [line for line in proc.stdout.splitlines() if line]

    def test_a_value_option_does_not_become_the_command(self):
        self.assertEqual(
            set(self._candidates(["dt", "--home", "/tmp/x", "task", ""], 4)),
            {"create", "done", "list", "update", "--help", "-h"},
        )

    def test_the_positional_choices_are_offered(self):
        self.assertEqual(
            set(self._candidates(["dt", "completion", ""], 2)),
            {"bash", "fish", "zsh", "--help", "-h"},
        )

    def test_a_leading_flag_is_not_a_command(self):
        self.assertIn(
            "list", self._candidates(["dt", "--json", "task", ""], 3)
        )

    def test_a_positional_keeps_the_leaf_flags(self):
        # The first argument is not a subcommand: the walk must stop at
        # "fact edit" and offer its flags, not fall through to an empty set.
        self.assertEqual(
            set(self._candidates(["dt", "fact", "edit", "abc123", ""], 4)),
            {"--confidence", "--help", "--sensitivity", "--tags", "--value", "-h"},
        )

    def test_a_value_option_after_a_positional_still_skips_its_argument(self):
        self.assertEqual(
            set(self._candidates(["dt", "fact", "edit", "abc123", "--value", "x", ""], 6)),
            {"--confidence", "--help", "--sensitivity", "--tags", "--value", "-h"},
        )


@unittest.skipUnless(shutil.which("zsh"), "zsh is not installed")
class ZshCompletionTest(unittest.TestCase):
    """Drive the zsh function with a compadd stub outside a completion widget."""

    def _candidates(self, words, current):
        script = completion.render("zsh", build_parser())
        path = Path(tempfile.mkdtemp()) / "dt.zsh"
        path.write_text(script, encoding="utf-8")
        quoted = " ".join('"{}"'.format(word) for word in words)
        program = (
            "compadd() {{ print -l -- \"$@\"; }}; "
            "words=({}); CURRENT={}; source {}".format(
                quoted, current, path
            )
        )
        proc = subprocess.run(["zsh", "-c", program], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return {line for line in proc.stdout.splitlines() if line and line != "--"}

    def test_a_positional_keeps_the_leaf_flags(self):
        self.assertEqual(
            self._candidates(["dt", "fact", "edit", "abc123", ""], 5),
            {"--confidence", "--help", "--sensitivity", "--tags", "--value", "-h"},
        )

    def test_four_levels_still_match(self):
        self.assertIn(
            "list", self._candidates(["dt", "--home", "/x", "task", ""], 5)
        )


@unittest.skipUnless(shutil.which("fish"), "fish is not installed")
class FishCompletionTest(unittest.TestCase):
    """Drive the fish path walk with a commandline stub."""

    def test_a_positional_keeps_the_leaf_flags(self):
        script = completion.render("fish", build_parser())
        path = Path(tempfile.mkdtemp()) / "dt.fish"
        path.write_text(script, encoding="utf-8")
        program = textwrap.dedent(
            """
            function commandline
                if test "$argv[1]" = "-opc"
                    printf '%s\\n' dt fact edit abc123
                end
            end
            source {script}
            __dt_candidates
            """
        ).format(script=path)
        proc = subprocess.run(["fish", "-c", program], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(
            set(proc.stdout.split()),
            {"--confidence", "--help", "--sensitivity", "--tags", "--value", "-h"},
        )


if __name__ == "__main__":
    unittest.main()
