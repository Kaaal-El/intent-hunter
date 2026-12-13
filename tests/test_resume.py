import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile
import unittest
from unittest.mock import patch

from intent_hunter import __main__, checkpoint, review


class ResumeTests(unittest.TestCase):
    def test_existing_output_uses_resume_options_without_flag(self):
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / "run.json").write_text("{}")
            for command in ([], ["run", "app.apk"]):
                with patch("sys.argv", ["intent-hunter", *command, "--out", directory, "--model", "fixture"]):
                    with patch("sys.stdin", io.StringIO()), patch.object(__main__, "execute", return_value=0) as execute:
                        self.assertEqual(__main__.main(), 0)
                args = execute.call_args.args[0]
                self.assertTrue(args.resume)
                self.assertIn("model", args.explicit_options)

    def test_restarts_at_first_damaged_or_unfinished_stage(self):
        apk_hash = "1" * 64
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            record = {
                "apk": {"sha256": apk_hash},
                "stages": dict.fromkeys(checkpoint.STAGES, "pending"),
                "checkpoint": {"artifacts": {}},
            }
            for stage in ("intake", "manifest", "dex_index"):
                for name in checkpoint.OUTPUTS[stage]:
                    artifact = {"apk_sha256": apk_hash}
                    if name == "activity-roots.json":
                        artifact["excluded_activities"] = []
                    (folder / name).write_text(json.dumps(artifact))
                record["checkpoint"]["artifacts"][stage] = checkpoint.artifact_hashes(folder, stage, apk_hash)
                record["stages"][stage] = "passed"
            record["stages"]["call_graph"] = "interrupted"
            stage, preserved = checkpoint.first_unfinished(folder, record, {}, {})
            self.assertEqual(stage, "call_graph")
            self.assertEqual(tuple(preserved), ("intake", "manifest", "dex_index"))
            (folder / "activity-roots.json").write_text(json.dumps({"apk_sha256": apk_hash}))
            record["checkpoint"]["artifacts"]["dex_index"]["activity-roots.json"] = checkpoint.digest(
                folder / "activity-roots.json"
            )
            stage, preserved = checkpoint.first_unfinished(folder, record, {}, {})
            self.assertEqual(stage, "dex_index")
            self.assertEqual(tuple(preserved), ("intake", "manifest"))
            (folder / "component-inventory.json").write_text("{}")
            stage, preserved = checkpoint.first_unfinished(folder, record, {}, {})
            self.assertEqual(stage, "manifest")
            self.assertEqual(tuple(preserved), ("intake",))

    def test_reruns_interrupted_model_request_and_reuses_successful_window(self):
        client = review.LocalModel("http://127.0.0.1:1234", "fixture", None)
        answer = {"claims": [], "unknowns": ["Example observation"]}
        with TemporaryDirectory() as directory, patch.object(client, "check_memory"):
            folder = Path(directory)

            def prepare(plan):
                batches = review.ReviewBatches(folder, client, 1, review.INPUT_BYTES, plan)
                for number in (1, 2, 3):
                    read_id = f"read:{number}"
                    packet = {"component": "Fixture", "read": {"id": read_id}, "segments": []}
                    job = {"chain_id": "0" * 64, "window": number, "component": "Fixture",
                           "read_id": read_id, "results": {}}
                    batches.add(packet, job, "context")
                return batches

            with TemporaryFile(mode="w+t", encoding="utf-8", dir=folder) as plan:
                with patch.object(client, "complete", side_effect=[answer, KeyboardInterrupt]) as complete:
                    with self.assertRaises(KeyboardInterrupt):
                        prepare(plan).run()
                    before = [call.args[0] for call in complete.call_args_list]
            with TemporaryFile(mode="w+t", encoding="utf-8", dir=folder) as plan:
                stderr = io.StringIO()
                with patch.object(client, "complete", return_value=answer) as complete, \
                        review.progress.console(stderr):
                    batches = prepare(plan)
                    batches.run()
                    self.assertEqual(batches.reused, 1)
                    self.assertEqual(complete.call_count, 2)
                    self.assertEqual(complete.call_args_list[0].args[0], before[1])
                    self.assertNotIn(before[0], [call.args[0] for call in complete.call_args_list])
                lines = stderr.getvalue().splitlines()
                self.assertIn("33%  Model batches processed  (1/3)", lines[0])
                self.assertIn("Batch 2/3 · request 1", lines[1])
                self.assertIn("Batch 3/3 · request 2", lines[3])
                self.assertIn("100%  Model batches processed  (3/3)", lines[-1])
            with TemporaryFile(mode="w+t", encoding="utf-8", dir=folder) as plan:
                stderr = io.StringIO()
                with patch.object(client, "complete") as complete, review.progress.console(stderr):
                    batches = prepare(plan)
                    batches.run()
                complete.assert_not_called()
                self.assertIn("100%  Model batches processed  (3/3)", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
