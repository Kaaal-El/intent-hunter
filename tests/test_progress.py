from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from intent_hunter import progress


class Terminal(StringIO):
    def isatty(self):
        return True


class ProgressAcceptance(unittest.TestCase):
    def test_interactive_progress_line_is_cleared_before_stage_outcome(self):
        terminal = Terminal()
        with progress.console(terminal):
            progress.stage("example", "running")
            self.assertEqual(list(progress.track([1, 2], "Counting items")), [1, 2])
            progress.stage("example", "passed")
        output = terminal.getvalue()
        self.assertIn("\r\x1b[K  [==================] Counting items 2/2\n", output)
        self.assertIn("\n[example] Completed", output)

    def test_external_tool_counts_are_logged_on_return(self):
        with TemporaryDirectory() as directory:
            status = Path(directory) / "status"
            stream = StringIO()
            with progress.console(stream), progress.waiting("JADX", status):
                status.write_text("Reading DEX members\t3\t3", encoding="utf-8")
        self.assertIn("Reading DEX members 3/3\n", stream.getvalue())
        self.assertNotIn("\x1b", stream.getvalue())
