import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from intent_hunter import components, dex, graph


ROOT = Path(__file__).resolve().parents[1]
APK = ROOT / "fixtures/stage4/graph.apk"
PACKAGE = "org.intenthunter.graph"
CREATE = "onCreate(Landroid/os/Bundle;)V"


def method(class_name, signature):
    return f"L{PACKAGE.replace('.', '/')}/{class_name};->{signature}"


class GraphAcceptance(unittest.TestCase):
    def cli(self, *args, expected_code=0):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "intent_hunter", *args],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, expected_code, result.stderr)
        return result

    def test_pipeline_and_standalone_agents(self):
        try:
            dex.runtime(None)
            components.find_apkanalyzer()
        except (dex.DexError, components.ManifestError) as error:
            self.skipTest(str(error))

        with TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            out = workspace / "run"
            self.cli("run", APK, "--out", out, "--through", "call-graph", "--callback", CREATE)
            result = graph.read_artifact(out / "call-graph.json")
            run = graph.read_artifact(out / "run.json")
            self.assertEqual(run["stages"]["call_graph"], "passed")
            self.assertEqual(run["stages"]["input_discovery"], "pending")
            self.assertEqual(result["traversal_status"], "complete")
            self.assertEqual(result["component_inventory"], graph.read_artifact(out / "component-inventory.json"))

            activity, alias, other = result["roots"]
            self.assertEqual([root["component"] for root in result["roots"]],
                             [f"{PACKAGE}.{name}" for name in ("GraphActivity", "GraphAlias", "OtherActivity")])
            self.assertEqual(activity["entry_method_ids"], [method("GraphActivity", CREATE)])
            self.assertEqual(other["entry_method_ids"], [method("OtherActivity", CREATE)])
            self.assertEqual(activity["reachable_method_ids"], alias["reachable_method_ids"])
            self.assertEqual(activity["edge_ids"], alias["edge_ids"])

            cycle = method("Shared", "cycle()V")
            shared = method("Shared", "visit()V")
            self.assertEqual(set(activity["reachable_method_ids"]) & set(other["reachable_method_ids"]), {shared})
            self.assertIn(cycle, activity["reachable_method_ids"])
            self.assertNotIn(method("Shared", "unreachable()V"), {item["id"] for item in result["methods"]})

            edges = {edge["id"]: edge for edge in result["edges"]}
            self.assertEqual(len(edges), len(result["edges"]))
            interface = next(edge for edge in edges.values() if edge["site"]["opcode"] == "invoke-interface")
            self.assertEqual(interface["targets"], [method("Second", "run()V"), method("Step", "run()V")])
            virtual = next(edge for edge in edges.values() if edge["site"]["target_method"]
                           == method("First", "virtualCall()V") and edge["site"]["opcode"] == "invoke-virtual")
            self.assertEqual(virtual["targets"], [method("First", "virtualCall()V"),
                                                   method("OverrideFirst", "virtualCall()V")])
            super_call = next(edge for edge in edges.values() if edge["caller"] == method(
                "OverrideFirst", "virtualCall()V"))
            self.assertEqual(super_call["targets"], [method("First", "virtualCall()V")])
            dex_index = graph.read_artifact(out / "dex-index.json")
            invokes = {item["id"]: item["invokes"] for cls in dex_index["classes"] for item in cls["methods"]}
            self.assertTrue(all(edge["site"] in invokes[edge["caller"]] for edge in edges.values()))
            self.assertEqual([edge["targets"] for edge in edges.values() if edge["caller"] == cycle], [[cycle]])
            unresolved = [edges[edge_id] for edge_id in result["unresolved_edge_ids"]]
            self.assertTrue(any(edge["site"]["target_method"] == f"Landroid/app/Activity;->{CREATE}"
                                and edge["unresolved"] == ["external_method"] for edge in unresolved))
            self.assertTrue(any(edge["targets"] == [method("Shared", "nativeCall()V")]
                                and edge["unresolved"] == ["native_method"] for edge in unresolved))
            self.assertTrue(any("dynamic_loading" in edge["unresolved"] for edge in unresolved))
            self.assertTrue(any("reflection" in edge["unresolved"] for edge in unresolved))

            dispatch_dir = workspace / "dispatch"
            graph_dir = workspace / "graph"
            self.cli("dispatch", out / "dex-index.json", "--out", dispatch_dir)
            self.cli("call-graph", dispatch_dir / "dispatch.json", out / "activity-roots.json",
                     out / "component-inventory.json", "--out", graph_dir)
            for path in (dispatch_dir / "dispatch.json", graph_dir / "call-graph.json"):
                self.assertEqual((out / path.name).read_bytes(), path.read_bytes())

            mismatched = graph.read_artifact(out / "activity-roots.json")
            mismatched["apk_sha256"] = "0" * 64
            roots_path = workspace / "mismatched.json"
            roots_path.write_text(json.dumps(mismatched), encoding="utf-8")
            error = self.cli("call-graph", dispatch_dir / "dispatch.json", roots_path,
                             out / "component-inventory.json", "--out", workspace / "mismatch", expected_code=1)
            self.assertIn("matching APK SHA-256", error.stderr)

    def test_interruption_retains_completed_roots(self):
        roots = [
            {"entry_method_ids": [name], "traversal_status": "pending",
             "reachable_method_ids": [], "edge_ids": []}
            for name in ("first", "second", "third")
        ]
        methods = {"first": {"id": "first", "edges": []}}
        with patch.object(graph, "reachable", side_effect=[(["first"], []), KeyboardInterrupt]):
            result = graph.traverse("hash", {}, roots, methods, {})
        self.assertEqual(result["traversal_status"], "interrupted")
        self.assertEqual(result["methods"], [{"id": "first"}])
        self.assertEqual([root["traversal_status"] for root in result["roots"]],
                         ["complete", "interrupted", "pending"])
        self.assertEqual([root["reachable_method_ids"] for root in result["roots"]], [["first"], [], []])
