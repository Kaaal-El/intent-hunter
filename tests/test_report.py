from contextlib import redirect_stderr
from io import StringIO
import json
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from intent_hunter import components, dex, report, review
from intent_hunter.__main__ import main
from intent_hunter.graph import read_artifact


APK = Path(__file__).resolve().parents[1] / "fixtures/stage6/flow.apk"


def model_response(payload):
    packet = json.loads(payload["messages"][1]["content"])

    def answer(window):
        return {"claims": [{"category": "forwarding", "statement": "Fixture model response",
                            "evidence_ids": [window["read"]["id"]]}], "unknowns": []}

    if "windows" in packet:
        return {"results": [{"id": window["id"], **answer(window)} for window in packet["windows"]]}
    return answer(packet)


class ReportAcceptance(unittest.TestCase):
    def test_java_style_calls(self):
        self.assertEqual(report.java_call("Lcom/example/Outer$Inner;->accept([I[[Ljava/lang/String;Z)V"),
                         "Outer.Inner.accept(int[], String[][], boolean)")
        self.assertEqual(report.java_call("Lcom/example/Example;-><init>()V"), "new Example()")
        self.assertEqual(report.java_call("onNewIntent(Landroid/content/Intent;)V"), "onNewIntent(Intent)")
        self.assertEqual(report.java_call("Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;",
                                          key="name"), 'Intent.getStringExtra("name")')

    def cli(self, *args, expected_code=0):
        stderr = StringIO()
        with patch("sys.argv", ["intent-hunter", *map(str, args)]), redirect_stderr(stderr):
            status = main()
        self.assertEqual(status, expected_code, stderr.getvalue())
        return stderr.getvalue()

    def check_references(self, folder):
        usage = read_artifact(folder / "intent-usage.json")
        sources = {name: read_artifact(folder / path) for name, path in usage["artifacts"].items()}
        self.assertTrue(all(item["apk_sha256"] == usage["apk_sha256"] for item in sources.values()))
        reads = {row["id"]: row for row in sources["input-reads.json"]["reads"]}
        edges = {row["id"]: row for row in sources["call-graph.json"]["edges"]}
        evidence = {row["id"]: row for row in sources["value-flow.json"]["evidence"]}
        trace_roots = {(trace["read_id"], root["component"]): root
                       for trace in sources["value-flow.json"]["traces"] for root in trace["roots"]}
        self.assertEqual(usage["evidence"], list(evidence.values()))
        self.assertEqual([item["read"] for item in usage["inputs"]], list(reads.values()))
        coverage = {root["component"]: root for root in usage["root_coverage"]}
        self.assertIn("org.intenthunter.flow.FlowAlias", coverage)
        for item in usage["inputs"]:
            read = item["read"]
            self.assertEqual(edges[read["edge_id"]]["caller"], read["method_id"])
            for root in item["roots"]:
                trace = trace_roots[read["id"], root["component"]]
                self.assertEqual(set(root["evidence_ids"]), set(trace["evidence_ids"]))
                self.assertEqual(root["entry_paths"], trace["entry_paths"])
                for use in root["consumer_paths"]:
                    caller = read["method_id"]
                    for call in use["calls_from_reader"] or []:
                        edge = edges[call["edge_id"]]
                        self.assertEqual(edge["caller"], caller)
                        self.assertIn(call["target"], edge["targets"])
                        self.assertTrue(set(call["evidence_ids"]) <= set(root["evidence_ids"]))
                        caller = call["target"]
                    if use["calls_from_reader"] is not None:
                        self.assertEqual(caller, use["method_id"])
                    self.assertTrue(all(evidence[identifier]["role"] == "consumer"
                                        for identifier in use["evidence_ids"]))
                for window in root["review"]:
                    for result in window["results"].values():
                        if result["artifact"] is None:
                            self.assertEqual(result["status"], "pending")
                            continue
                        source = read_artifact(folder / result["artifact"])
                        self.assertTrue(set(source["evidence_ids"]) <= {*root["evidence_ids"], read["id"]})
                        for claim in result.get("claims", []):
                            self.assertTrue(set(claim["evidence_ids"]) <= set(source["evidence_ids"]))
        return usage

    def test_pipeline_and_standalone_report_with_complete_and_pending_review(self):
        try:
            dex.runtime(None)
            components.find_apkanalyzer()
        except (dex.DexError, components.ManifestError) as error:
            self.skipTest(str(error))

        with TemporaryDirectory() as directory:
            root = Path(directory)
            offline = root / "offline"
            complete = root / "complete"
            args = ("run", APK, "--through", "report", "--min-free-memory-percent", "0")
            with patch.object(review.LocalModel, "complete", side_effect=review.ModelUnavailable("offline")):
                self.cli(*args, "--out", offline, expected_code=1)
            stages = read_artifact(offline / "run.json")["stages"]
            self.assertEqual((stages["local_review"], stages["report"]), ("pending", "passed"))
            partial = self.check_references(offline)
            self.assertGreater(partial["local_review"]["pending_queries"], 1)
            self.assertIn("pending queries.", (offline / "report.md").read_text())

            with patch.object(review.LocalModel, "complete", side_effect=model_response) as model:
                self.cli(*args, "--out", complete)
            model.assert_called()
            stages = read_artifact(complete / "run.json")["stages"]
            self.assertEqual((stages["local_review"], stages["report"]), ("passed", "passed"))
            usage = self.check_references(complete)
            self.assertEqual(usage["local_review"]["pending_queries"], 0)
            self.assertTrue(any(claim["statement"] == "Fixture model response"
                                for item in usage["inputs"] for root in item["roots"] for window in root["review"]
                                for result in window["results"].values() for claim in result.get("claims", [])))
            markdown = (complete / "report.md").read_text()
            self.assertIn("Coverage and review", markdown)
            self.assertIn('`onNewIntent(Intent)` → `Helpers.inspect(Intent)` → `Intent.getStringExtra("delivered")`',
                          markdown)
            self.assertIn("`Helpers.usesSecond(String, String)` → `Log.i(String, String)`", markdown)
            self.assertIn("`Uri.getQueryParameter(String)`", markdown)
            self.assertNotIn("Ljava/lang/String;", markdown)
            self.assertNotIn("Fixture model response", markdown)

            for folder in (offline, complete):
                names = ("intent-usage.json", "report.md")
                expected = [(folder / name).read_bytes() for name in names]
                self.cli("report", folder, "--out", folder)
                self.assertEqual([(folder / name).read_bytes() for name in names], expected)
            for name in partial["artifacts"]:
                self.assertEqual((offline / name).read_bytes(), (complete / name).read_bytes())

            static = root / "static"
            static.mkdir()
            for name in partial["artifacts"]:
                copyfile(offline / name, static / name)
            self.cli("report", static, "--out", static / "nested")
            self.assertEqual(self.check_references(static / "nested")["local_review"]["status"], "not_run")

            index = read_artifact(complete / "local-review/index.json")
            entry = next(job["results"]["behavior"] for job in index["windows"]
                         if read_artifact(
                             complete / "local-review" / job["results"]["behavior"]["path"]
                         )["source"] == "model")
            result_path = complete / "local-review" / entry["path"]
            result = read_artifact(result_path)
            result["result"]["claims"][0]["evidence_ids"] = ["foreign"]
            review.save(result_path, result)
            invalid = root / "invalid"
            diagnostic = self.cli("report", complete, "--out", invalid, expected_code=1)
            self.assertIn("citation outside the request", diagnostic)
            self.assertFalse((invalid / "report.md").exists())
