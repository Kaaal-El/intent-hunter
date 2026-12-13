from io import StringIO
from pathlib import Path
import unittest
from unittest.mock import patch

from intent_hunter import progress


class Terminal(StringIO):
    def isatty(self):
        return True


class ProgressTests(unittest.TestCase):
    def test_redirected_stderr_does_not_start_live_progress(self):
        stream = StringIO()
        with patch.dict("os.environ", {"FORCE_COLOR": "1", "TTY_INTERACTIVE": "1"}):
            with progress.console(stream):
                progress.stage("intake", "running")
                progress.update("Checking ZIP members", 0, 3_624, force=True)
                progress.update("Checking ZIP members", 3_624, 3_624, final=True)
                progress.stage("intake", "passed")
        output = stream.getvalue()
        self.assertIn("3,624 ZIP entries validated", output)
        self.assertNotIn("Checking ZIP members", output)
        self.assertNotIn("\x1b", output)

    def test_plain_verbose_progress_includes_operation_counts(self):
        stream = Terminal()
        with progress.console(stream, plain=True, verbose=True):
            progress.stage("input_discovery", "running")
            progress.update("Scanning methods for input reads", 78_442, 78_442, final=True)
            progress.stage("input_discovery", "passed")
        self.assertIn("Scanning methods for input reads 78,442/78,442", stream.getvalue())
        self.assertNotIn("\x1b", stream.getvalue())

    def test_processed_batches_can_have_failed_and_pending_windows(self):
        stream = StringIO()
        with progress.console(stream, quiet=True):
            progress.header(Path("sample.apk"), Path("out"), "fixture", "report")
            progress.stage("intake", "running")
            progress.stage("intake", "passed")
            progress.stage("local_review", "running")
            jobs = [{"results": {}} for _ in range(3)]
            progress.review_plan(1, jobs, 2, 1)
            progress.review_result(None, submitted=True)
            progress.review_result("Fixture result rejected", submitted=True)
            progress.review_batch(2, 1, 2)
            progress.stage("local_review", "pending")
            progress.finish(1, partial=True)
        output = stream.getvalue()
        self.assertIn("2/2 model batches processed · 1 request submitted", output)
        self.assertIn("1 cached · 1 successful · 1 pending (1 failed, 0 skipped)", output)
        self.assertIn("Reason: Fixture result rejected", output)
        self.assertIn("STATUS   Partial analysis", output)
        self.assertNotIn("APK intake", output)

    def test_redirected_model_progress_reports_real_batch_counts(self):
        stream = StringIO()
        with progress.console(stream):
            progress.stage("local_review", "running")
            progress.review_plan(1, [{"results": {}}] * 3, 3, 0)
            progress.review_batch(0, 1, 3)
            progress.review_result(None, submitted=True)
            progress.review_batch(1, 1, 3)
            progress.review_result(None, submitted=True)
            progress.review_batch(2, 2, 3)
        output = stream.getvalue()
        self.assertIn("33% (1/3)", output)
        self.assertNotIn("66% (2/3)", output)

    def test_live_cursor_is_restored_on_exception(self):
        stream = Terminal()
        with patch.dict("os.environ", {"TERM": "xterm", "TTY_COMPATIBLE": "1", "TTY_INTERACTIVE": "1"}):
            with self.assertRaises(KeyboardInterrupt), progress.console(stream):
                progress.stage("local_review", "running")
                raise KeyboardInterrupt
        self.assertIn("\x1b[?25l", stream.getvalue())
        self.assertIn("\x1b[?25h", stream.getvalue())
        self.assertFalse(progress.enabled())

    def test_duration_rounds_across_minute_boundary(self):
        self.assertEqual(progress.duration(2.3), "2.3s")
        self.assertEqual(progress.duration(59.99), "1m 00s")
        self.assertEqual(progress.duration(90.2), "1m 30s")
        self.assertEqual(progress.duration(385), "6m 25s")


if __name__ == "__main__":
    unittest.main()
