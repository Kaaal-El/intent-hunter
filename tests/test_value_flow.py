import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from intent_hunter import components, dex, graph


ROOT = Path(__file__).resolve().parents[1]
APK = ROOT / "fixtures/stage6/flow.apk"
PACKAGE = "org.intenthunter.flow"
FLOW_ROOT = f"{PACKAGE}.FlowActivity"
ALIAS = f"{PACKAGE}.FlowAlias"
OTHER = f"{PACKAGE}.OtherActivity"


class ValueFlowAcceptance(unittest.TestCase):
    def cli(self, *args, expected_code=0):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "intent_hunter", *args],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, expected_code, result.stderr)
        return result

    def test_pipeline_coverage_and_review_evidence(self):
        try:
            dex.runtime(None)
            components.find_apkanalyzer()
        except (dex.DexError, components.ManifestError) as error:
            self.skipTest(str(error))

        with TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            out = workspace / "run"
            result = self.cli("run", APK, "--out", out, "--through", "value-flow")
            self.assertEqual(result.stdout, "")
            stages = ("intake", "manifest", "dex-index", "call-graph", "input-discovery", "value-flow")
            boundaries = [line.split(" (")[0] for line in result.stderr.splitlines() if line.startswith("[")]
            self.assertEqual(boundaries, [f"[{stage}] {state}" for stage in stages
                                          for state in ("Starting", "Completed")])
            for label in ("Reading DEX members", "Resolving dispatch methods", "Scanning methods for input reads",
                          "Building value-flow evidence by root"):
                self.assertRegex(result.stderr, rf"{label} \d+/\d+")
            run = graph.read_artifact(out / "run.json")
            self.assertEqual(run["stages"]["value_flow"], "passed")
            self.assertEqual(run["stages"]["local_review"], "pending")
            inputs = out / "input-reads.json"
            inventory = out / "apk-inventory.json"
            graph_path = out / "call-graph.json"
            flow_path = out / "value-flow.json"
            reads = graph.read_artifact(inputs)["reads"]
            flow = graph.read_artifact(flow_path)
            calls = graph.read_artifact(graph_path)
            self.assertEqual(flow["schema_version"], 1)
            self.assertEqual(flow["apk_sha256"], run["apk"]["sha256"])
            self.assertTrue(any("implicit class initialization" in item for item in flow["limitations"]))
            self.assertEqual(len(reads), 13)
            self.assertEqual(flow["scope"], "incoming_activity_intents")
            evidence = {item["id"]: item for item in flow["evidence"]}
            self.assertEqual(len(evidence), len(flow["evidence"]))

            read_by_id = {item["id"]: item for item in reads}
            trace_by_key = {}
            paths_by_key = {}
            excluded = set()
            graph_roots = {root["component"]: root for root in calls["roots"]}
            for trace in flow["traces"]:
                read = read_by_id[trace["read_id"]]
                if not trace["roots"]:
                    excluded.add(read["key"])
                    continue
                primary, alias = trace["roots"]
                self.assertEqual([primary["component"], alias["component"]], [FLOW_ROOT, ALIAS])
                self.assertEqual(primary["evidence_ids"], alias["evidence_ids"])
                rows = [evidence[item] for item in primary["evidence_ids"]]
                self.assertEqual(len({row["id"] for row in rows}), len(rows))
                reader, = [row for row in rows if row["role"] == "reader"]
                self.assertEqual(reader["edge_id"], read["edge_id"])
                self.assertEqual(reader["method_id"], read["method_id"])
                self.assertEqual(reader["instruction_offset"], read["instruction_offset"])
                for row in rows:
                    self.assertIn(row["method_id"], graph_roots[FLOW_ROOT]["reachable_method_ids"])
                    if row["edge_id"]:
                        self.assertIn(row["edge_id"], graph_roots[FLOW_ROOT]["edge_ids"])
                trace_by_key[read["key"]] = rows
                paths_by_key[read["key"]] = primary["entry_paths"]
            self.assertEqual(excluded, {"saved", "result", "wrapped"})
            self.assertEqual(len(trace_by_key) + len(excluded), len(reads))

            label = trace_by_key["label"]
            calls_with_value = [item for item in label if item["operation"] == "call_argument"]
            targets = {item["target"].split("->")[1].split("(")[0] for item in calls_with_value}
            self.assertEqual(targets, {
                "relay", "identity", "inBranch", "receive", "remember", "storeStatic", "normalized",
                "relayRecursively", "recursive", "wideArguments", "usesSecond",
            })
            relay, = [item for item in calls_with_value if "->relay(J" in item["target"]]
            self.assertEqual(relay["argument_word"], 2)
            wide, = [item for item in calls_with_value if "->wideArguments(" in item["target"]]
            self.assertEqual((wide["argument_word"], wide["opcode"]), (5, "invoke-static/range"))
            second, = [item for item in calls_with_value if "->usesSecond(" in item["target"]]
            self.assertEqual(second["argument_word"], 1)
            self.assertFalse(any("->unrelated(" in (item["target"] or "") for item in label))
            self.assertTrue(any(item["operation"] == "field_read" and "->onResume(" in item["method_id"]
                                for item in label))
            self.assertTrue(any("->onStart(" in path["entry_method"] for path in paths_by_key["start"]))
            self.assertEqual({path["origin"] for path in paths_by_key["resume"]},
                             {"launch_intent", "redelivered_intent"})
            delivered, = paths_by_key["delivered"]
            self.assertEqual(delivered["origin"], "redelivered_intent")
            self.assertIn("->onNewIntent(", delivered["entry_method"])
            delivered_call, = delivered["calls"]
            self.assertIn("->inspect(", delivered_call["target"])
            self.assertEqual(sum(edge["site"]["target_method"] == delivered_call["target"]
                                 for edge in calls["edges"]), 2)
            dispatch = [item for item in calls_with_value if "->receive(" in item["target"]]
            self.assertEqual(len({item["edge_id"] for item in dispatch}), 1)
            self.assertEqual({item["target"].split(";", 1)[0].rsplit("/", 1)[-1] for item in dispatch},
                             {"FirstHandler", "SecondHandler"})
            self.assertEqual(sum(item["operation"] == "call_return" and "->relay(J" in item["target"]
                                 for item in label), 1)
            for field in ("remembered", "shared"):
                for operation in ("field_write", "field_read"):
                    self.assertTrue(any(item["operation"] == operation and
                                        f"->{field}:" in item["target"] for item in label))
            self.assertTrue(any(item["role"] == "boundary" and "native_method" in item["reasons"]
                                for item in label))
            self.assertTrue(any(item["role"] == "boundary" and "external_method" in item["reasons"]
                                for item in label))
            self.assertTrue(any(item["operation"] == "modeled_call" and "->getQueryParameter(" in item["target"]
                                for item in trace_by_key[None]))
            self.assertTrue(any(item["operation"] == "call_argument" and "->path(" in item["target"]
                                for item in trace_by_key[None]))
            self.assertTrue(any(item["operation"] == "derived_instruction" for item in trace_by_key["amount"]))
            self.assertTrue(any(item["operation"] == "call_argument" and "->tag(" in item["target"]
                                for item in trace_by_key["tags"]))
            self.assertTrue(any(item["operation"] == "caught_exception" for item in trace_by_key["exception"]))
            self.assertTrue(any(item["operation"] == "call_argument" and "->caught(" in item["target"]
                                for item in trace_by_key["exception"]))
            branch, = [item for item in trace_by_key["flag"] if item["role"] == "consumer"]
            self.assertEqual(len(branch["successor_offsets"]), 2)
            origins = {read["key"]: read["receiver_origin"]["kind"] for read in reads}
            self.assertEqual(origins["saved"], "saved_state")
            self.assertEqual(origins["result"], "activity_result_intent")
            self.assertEqual(origins["wrapped"], "unknown")

            edges = {edge["id"]: edge for edge in calls["edges"]}
            dex_index = graph.read_artifact(out / "dex-index.json")
            invocations = {method["id"]: method["invokes"] for cls in dex_index["classes"]
                           for method in cls["methods"]}
            for coverage in flow["root_coverage"]:
                root = graph_roots[coverage["component"]]
                self.assertEqual(coverage["entry_method_ids"], root["entry_method_ids"])
                self.assertEqual(coverage["mapped_call_sites"], len(root["edge_ids"]))
                self.assertEqual(coverage["reachable_methods"], len(root["reachable_method_ids"]))
                self.assertCountEqual(coverage["unresolved_edge_ids"],
                                      (edge_id for edge_id in root["edge_ids"] if edges[edge_id]["unresolved"]))
                for method in root["reachable_method_ids"]:
                    self.assertCountEqual(
                        (edges[edge_id]["site"] for edge_id in root["edge_ids"] if edges[edge_id]["caller"] == method),
                        invocations[method],
                    )
            self.assertTrue(any(method.endswith("-><init>()V") for method in graph_roots[FLOW_ROOT]["entry_method_ids"]))
            self.assertTrue(any(method.endswith("->construction()V")
                                for method in graph_roots[FLOW_ROOT]["reachable_method_ids"]))
            self.assertTrue(any(method.endswith("->consumeStatic()V")
                                for method in graph_roots[OTHER]["reachable_method_ids"]))

            standalone = workspace / "standalone"
            self.cli("value-flow", APK, inventory, graph_path, inputs, "--out", standalone)
            self.assertEqual((standalone / flow_path.name).read_bytes(), flow_path.read_bytes())

            omitted = next(edge["id"] for edge in calls["edges"]
                           if edge["caller"].endswith("->consumeStatic()V") and not edge["targets"])
            calls["edges"] = [edge for edge in calls["edges"] if edge["id"] != omitted]
            for root in calls["roots"]:
                root["edge_ids"] = [edge_id for edge_id in root["edge_ids"] if edge_id != omitted]
            calls["unresolved_edge_ids"] = [edge_id for edge_id in calls["unresolved_edge_ids"]
                                            if edge_id != omitted]
            incomplete = workspace / "incomplete.json"
            incomplete.write_text(json.dumps(calls), encoding="utf-8")
            rejected = workspace / "rejected"
            result = self.cli("value-flow", APK, inventory, incomplete, inputs, "--out", rejected,
                              expected_code=1)
            self.assertIn(f"Missing call graph edge at {omitted}", result.stderr)
            self.assertFalse((rejected / flow_path.name).exists())

            bad_reads = graph.read_artifact(inputs)
            bad_reads["reads"][0]["edge_id"] = omitted
            mismatched = workspace / "bad-reads.json"
            mismatched.write_text(json.dumps(bad_reads), encoding="utf-8")
            result = self.cli("value-flow", APK, inventory, graph_path, mismatched,
                              "--out", workspace / "wrong-read", expected_code=1)
            self.assertIn("Invalid input read reference", result.stderr)
