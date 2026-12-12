import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from intent_hunter import components, dex, graph


ROOT = Path(__file__).resolve().parents[1]
APK = ROOT / "fixtures/stage5/inputs.apk"
PACKAGE = "org.intenthunter.inputs"


class InputDiscoveryAcceptance(unittest.TestCase):
    def cli(self, *args, expected_code=0):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "intent_hunter", *args],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, expected_code, result.stderr)
        return result

    def test_pipeline_and_standalone(self):
        try:
            dex.runtime(None)
            components.find_apkanalyzer()
        except (dex.DexError, components.ManifestError) as error:
            self.skipTest(str(error))

        with TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            out = workspace / "run"
            self.cli("run", APK, "--out", out, "--through", "input-discovery")
            run = graph.read_artifact(out / "run.json")
            self.assertEqual(run["stages"]["input_discovery"], "passed")
            self.assertEqual(run["stages"]["value_flow"], "pending")
            output = out / "input-reads.json"
            artifact = graph.read_artifact(output)
            self.assertEqual(artifact["schema_version"], 1)
            self.assertEqual(artifact["apk_sha256"], run["apk"]["sha256"])
            reads = artifact["reads"]

            def outcome(read):
                origin = read["receiver_origin"]
                return (read["kind"], read["key_status"], read["key"], origin["kind"], origin["intent_origin"])

            self.assertCountEqual(map(outcome, reads), [
                ("intent_extra", "known", "count", "activity_get_intent", None),
                ("intent_data", "not_applicable", None, "activity_get_intent", None),
                ("intent_extras_bundle", "not_applicable", None, "activity_get_intent", None),
                ("bundle_value", "known", "label", "intent_extras_bundle", "activity_get_intent"),
                ("bundle_value", "known", "saved", "saved_state", None),
                ("bundle_value", "unknown", None, "unknown", None),
                ("intent_extra", "unknown", None, "activity_get_intent", None),
                ("intent_extra", "known", "try", "activity_get_intent", None),
                ("intent_extra", "known", "catch", "activity_get_intent", None),
                ("intent_extra", "known", "new", "on_new_intent", None),
                ("intent_extra", "known", "nested", "on_new_intent", None),
                ("bundle_value", "known", "inner", "intent_bundle_extra", "on_new_intent"),
                ("intent_data", "not_applicable", None, "on_new_intent", None),
            ])
            call_graph = graph.read_artifact(out / "call-graph.json")
            methods = {method["id"]: method for method in call_graph["methods"]}
            edges = {edge["id"]: edge for edge in call_graph["edges"]}
            self.assertEqual(len({read["id"] for read in reads}), len(reads))
            for read in reads:
                edge = edges[read["edge_id"]]
                self.assertEqual(edge["caller"], read["method_id"])
                self.assertEqual(read["getter"], edge["site"]["target_method"])
                for field in ("instruction_offset", "dex_file", "file_offset"):
                    self.assertEqual(read[field], edge["site"][field])
                self.assertEqual(read["dex_header_offset"], methods[read["method_id"]]["dex_header_offset"])
                self.assertEqual(read["roots"], [f"{PACKAGE}.InputActivity", f"{PACKAGE}.InputAlias"])

            inventory = out / "apk-inventory.json"
            standalone = workspace / "standalone"
            self.cli("input-discovery", APK, inventory, out / "call-graph.json", "--out", standalone)
            self.assertEqual((standalone / output.name).read_bytes(), output.read_bytes())

            invalid = workspace / "invalid.json"
            rejected = workspace / "rejected"
            invalid.write_text(json.dumps({**call_graph, "apk_sha256": "0" * 64}), encoding="utf-8")
            error = self.cli("input-discovery", APK, inventory, invalid, "--out", rejected, expected_code=1)
            self.assertIn("matching APK SHA-256", error.stderr)
            self.assertFalse((rejected / output.name).exists())

            invalid.write_text(json.dumps({**call_graph, "traversal_status": "interrupted"}), encoding="utf-8")
            error = self.cli("input-discovery", APK, inventory, invalid,
                             "--out", workspace / "interrupted", expected_code=1)
            self.assertIn("requires a completed call graph", error.stderr)
