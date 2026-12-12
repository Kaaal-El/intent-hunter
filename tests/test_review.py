from contextlib import redirect_stderr
from io import BytesIO, StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
import unittest
from unittest.mock import Mock, patch

from intent_hunter import progress, review
from intent_hunter.__main__ import main


def evidence(identifier, method, operation, edge=None, target=None):
    return {"id": identifier, "method_id": method, "operation": operation,
            "edge_id": edge, "target": target, "instruction_offset": 0}


def example():
    components = ("Activity", "Alias")
    edges = [
        {"id": "dispatch", "caller": "reader", "site": {"instruction_offset": 0},
         "targets": ["first", "second"], "unresolved": []},
        {"id": "recurse", "caller": "first", "site": {"instruction_offset": 0},
         "targets": ["reader"], "unresolved": []},
    ]
    rows = [
        evidence("read-use", "reader", "input_read"),
        evidence("to-first", "reader", "call_argument", "dispatch", "first"),
        evidence("to-second", "reader", "call_argument", "dispatch", "second"),
        evidence("cycle", "first", "call_argument", "recurse", "reader"),
        evidence("consume", "second", "modeled_call"),
    ]
    header = {"schema_version": 1, "apk_sha256": "a" * 64}
    graph = {**header, "traversal_status": "complete", "edges": edges, "roots": [
        {"component": component, "entry_method_ids": ["reader"],
         "reachable_method_ids": ["reader", "first", "second"], "edge_ids": ["dispatch", "recurse"]}
        for component in components
    ]}
    reads = {**header, "reads": [{"id": "read", "method_id": "reader", "roots": list(components),
                                "getter": "Landroid/content/Intent;->getBooleanExtra(Ljava/lang/String;Z)Z"}]}
    flow = {**header, "evidence": rows, "traces": [{"read_id": "read", "roots": [
        {"component": component, "evidence_ids": [row["id"] for row in rows]}
        for component in components
    ]}]}
    return graph, reads, flow


def write_example(folder, read_count=1):
    names = ("call-graph.json", "input-reads.json", "value-flow.json")
    graph, reads, flow = example()
    for number in range(1, read_count):
        read_id = f"read-{number}"
        reads["reads"].append({**reads["reads"][0], "id": read_id})
        flow["traces"].append({**flow["traces"][0], "read_id": read_id})
    for name, artifact in zip(names, (graph, reads, flow)):
        review.save(folder / name, artifact)


class ReviewAcceptance(unittest.TestCase):
    def test_cli_logs_pending_model_and_review_work(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            for name, artifact in zip(("call-graph.json", "input-reads.json", "value-flow.json"), example()):
                review.save(root / name, artifact)
            argv = ["intent-hunter", "behavior-review", folder, "--out", folder]
            stderr = StringIO()
            with (redirect_stderr(stderr), patch("sys.argv", argv),
                  patch.object(review.LocalModel, "complete", side_effect=review.ModelUnavailable("offline"))):
                self.assertEqual(main(), 1)
            text = stderr.getvalue()
            self.assertIn("[behavior-review] Starting", text)
            self.assertIn("0% 0/1 Batch 1/1 · request 1", text)
            self.assertIn("100% 1/1 Behavior batches processed", text)
            self.assertIn("Review graphs processed 2/2", text)
            self.assertIn("[behavior-review] Pending", text)

    def test_review_progress_counts_all_planned_batches_and_deduplicates_aliases(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            write_example(root, read_count=3)
            client = review.LocalModel(review.SERVER, review.MODEL, 1, min_free_percent=0)
            output = StringIO()
            answer = {"claims": [], "unknowns": ["No direct evidence"]}
            with progress.console(output), patch.object(client, "complete", return_value=answer) as calls:
                index = review.run(root, root, client, batch_size=1)
            self.assertEqual(index["status"], "passed")
            self.assertEqual(index["review_graph_count"], 6)
            self.assertEqual(index["reviewed_apk_method_count"], 3)
            self.assertEqual(calls.call_count, 3)
            text = output.getvalue()
            checkpoints = ("0% 0/3 Batch 1/3 · request 1", "33% 1/3 Batch 2/3 · request 2",
                           "66% 2/3 Batch 3/3 · request 3", "100% 3/3 Behavior batches processed")
            positions = [text.index(checkpoint) for checkpoint in checkpoints]
            self.assertEqual(positions, sorted(positions))

    def test_dispatch_chains_aliases_and_recursion(self):
        items = list(review.chains(*example()))
        self.assertEqual(len(items), 2)
        for component in ("Activity", "Alias"):
            segments, = [group for metadata, group in items if metadata["component"] == component]
            self.assertEqual({segment["candidate"] for segment in segments if segment.get("call_site") == "dispatch"},
                             {"first", "second"})
            self.assertTrue(any(segment.get("boundary") == "recursive call boundary" for segment in segments))
            self.assertTrue(any(segment.get("method") == "second" for segment in segments))

    def test_converging_calls_keep_evidence_without_repeating_shared_consumers(self):
        graph, reads, flow = example()
        for caller in ("first", "second"):
            call = f"{caller}-to-shared"
            graph["edges"].append({"id": call, "caller": caller, "site": {"instruction_offset": 0},
                                   "targets": ["shared"], "unresolved": []})
            flow["evidence"].append(evidence(call, caller, "call_argument", call, "shared"))
            for root in graph["roots"]:
                root["edge_ids"].append(call)
        flow["evidence"].append(evidence("shared-consumer", "shared", "modeled_call"))
        for root in graph["roots"]:
            root["reachable_method_ids"].append("shared")
        for trace in flow["traces"][0]["roots"]:
            trace["evidence_ids"] = [row["id"] for row in flow["evidence"]]

        segments = [segment for metadata, chain in review.chains(graph, reads, flow)
                    if metadata["component"] == "Activity" for segment in chain]
        ids = [row["id"] for segment in segments for row in segment["evidence"]]
        self.assertEqual(ids.count("shared-consumer"), 1)
        self.assertEqual({row["id"] for row in flow["evidence"]}, set(ids))
        self.assertEqual([segment["call_site"] for segment in segments if segment.get("shared_continuation")],
                         ["second-to-shared"])

    def test_focused_review_uses_only_linked_roots_and_keeps_verified_paths(self):
        graph, reads, flow = example()
        flow["scope"] = "incoming_activity_intents"
        activity, alias = flow["traces"][0]["roots"]
        activity["entry_paths"] = [{"entry_method": "reader", "origin": "launch_intent", "calls": []}]
        flow["traces"][0]["roots"] = [activity]
        (metadata, _), = review.chains(graph, reads, flow)
        self.assertNotEqual(metadata["component"], alias["component"])
        self.assertEqual(metadata["entry_paths"], activity["entry_paths"])
        self.assertEqual(metadata["intent_origins"], ["launch_intent"])

    def test_long_chains_split_without_losing_evidence(self):
        metadata = {"component": "Activity", "read": {"id": "read"}}
        segments = [
            {"call_site": f"edge:{n}", "candidate": f"callee:{n}",
             "evidence": [dict(evidence(f"row:{n}:{i}", f"method:{n}", "input_read"),
                               note="x" * 350) for i in range(3)]}
            for n in range(10)
        ]
        packets = review.windows(metadata, segments, 2200)
        self.assertGreater(len(packets), 1)
        original = {row["id"] for segment in segments for row in segment["evidence"]}
        recovered = {row["id"] for packet in packets for segment in packet["segments"]
                     for row in segment["evidence"]}
        self.assertEqual(original, recovered)
        for packet in packets:
            for question in review.QUESTIONS:
                self.assertLessEqual(len(review.encode(review.messages(question, packet))), 2200)

    def test_validates_claim_shape_and_rejects_foreign_citations(self):
        claim = {"category": "reading", "statement": "Reads an extra", "evidence_ids": ["read"]}
        result = {"claims": [claim], "unknowns": []}
        self.assertEqual(review.validate(result, "usage", {"read"}), result)
        with self.assertRaisesRegex(review.ReviewError, "citation outside"):
            review.validate(result, "usage", {"other-chain"})
        with self.assertRaises(review.ReviewError):
            review.validate({"claims": "malformed"}, "usage", {"read"})
        with self.assertRaises(review.ReviewError):
            review.validate({"claims": [], "unknowns": []}, "usage", {"read"})

    def test_model_envelope_accepts_only_complete_json(self):
        client = review.LocalModel(review.SERVER, review.MODEL, 1)
        client.opener = Mock()
        packet = {"read": {"id": "read"}, "segments": []}
        request = client.request("behavior", packet)
        answer = {"claims": [], "unknowns": ["Insufficient evidence"]}

        def respond(finish, content, reasoning):
            envelope = {"choices": [{"finish_reason": finish, "message": {
                "content": content, "reasoning_content": reasoning,
            }}]}
            client.opener.open.return_value = BytesIO(review.encode(envelope).encode("ascii"))

        respond("stop", "", review.encode(answer))
        self.assertEqual(client.complete(request), answer)
        respond("length", review.encode(answer), None)
        with self.assertRaisesRegex(review.ReviewError, "length"):
            client.complete(request)
        respond("stop", "", "I think the answer is " + review.encode(answer))
        with self.assertRaisesRegex(review.ReviewError, "Invalid JSON"):
            client.complete(request)

    def test_snippets_are_scoped_and_budgeted(self):
        metadata, segments = next(review.chains(*example()))
        snippets = {"read-use": "getIntent().getBooleanExtra(\"flag\", false)", "foreign": "ignored"}
        packet, = review.windows(metadata, segments, 4000, snippets)
        row, = packet["segments"][0]["evidence"]
        self.assertEqual(row["jadx_snippet"], snippets["read-use"])
        snippets["read-use"] = "x" * 5000
        packet, = review.windows(metadata, segments, 4000, snippets)
        row, = packet["segments"][0]["evidence"]
        self.assertNotIn("jadx_snippet", row)

    def test_batch_deduplicates_aliases_and_retries_only_invalid_or_missing_windows(self):
        class ModelDouble(review.LocalModel):
            def __init__(self):
                super().__init__(review.SERVER, review.MODEL, 1, min_free_percent=0)
                self.calls = []

            def complete(self, payload):
                windows = review.json.loads(payload["messages"][1]["content"])["windows"]
                self.calls.append(windows)
                if len(self.calls) == 1:
                    return {"results": [
                        {"id": "w1", "claims": [], "unknowns": ["Default is unknown"]},
                        {"id": "w2", "claims": [{"category": "forwarding", "statement": "Forwards input",
                                                 "evidence_ids": ["foreign"]}], "unknowns": []},
                    ]}
                if len(self.calls) == 2:
                    raise review.ModelUnavailable("offline")
                return {"results": [{"id": item["id"], "claims": [], "unknowns": ["Default is unknown"]}
                                    for item in windows]}

        with TemporaryDirectory() as folder:
            root = Path(folder)
            write_example(root, read_count=3)
            client = ModelDouble()
            first = review.run(root, root, client)
            self.assertEqual(first["status"], "pending")
            self.assertEqual([len(items) for items in client.calls], [3, 2])
            self.assertEqual(sum(job["results"]["behavior"]["status"] == "passed"
                                 for job in first["windows"]), 2)
            second = review.run(root, root, client)
            self.assertEqual(second["status"], "passed")
            self.assertEqual([len(items) for items in client.calls], [3, 2, 2])
            self.assertEqual(review.run(root, root, client), second)
            self.assertEqual(len(client.calls), 3)
            for job in second["windows"]:
                for agent, result in job["results"].items():
                    saved = review.read_artifact(root / "local-review" / result["path"])
                    self.assertEqual((saved["chain_id"], saved["agent"], saved["status"]),
                                     (job["chain_id"], agent, "passed"))
                    self.assertEqual(saved["source"], "static" if agent == "usage" else "model")

    def test_host_memory_guard_leaves_usage_available_without_model_calls(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            write_example(root)
            client = review.LocalModel(review.SERVER, review.MODEL, 1)
            with patch.object(review, "free_memory_percent", return_value=5), patch.object(client, "complete") as call:
                result = review.run(root, root, client)
            call.assert_not_called()
            self.assertEqual(result["status"], "pending")
            for job in result["windows"]:
                self.assertEqual(job["results"]["usage"]["status"], "passed")
                self.assertIn("memory headroom is 5%", job["results"]["behavior"]["diagnostic"])

    def test_small_context_keeps_static_usage_results(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            write_example(root)
            client = review.LocalModel(review.SERVER, review.MODEL, 1, context_tokens=1024)
            with patch.object(client, "complete") as call:
                result = review.run(root, root, client)
            call.assert_not_called()
            self.assertEqual(result["status"], "pending")
            for job in result["windows"]:
                self.assertEqual(job["results"]["usage"]["status"], "passed")
                self.assertEqual(job["results"]["behavior"]["diagnostic"], "Evidence exceeds the prompt budget")

    def test_adapter_detects_memory_and_context_errors_and_bounds_body(self):
        client = review.LocalModel(review.SERVER, review.MODEL, 1)
        client.opener = Mock()
        client.opener.open.side_effect = HTTPError(client.server, 500, "error", {}, BytesIO(b"out of memory"))
        with self.assertRaisesRegex(review.ModelUnavailable, "memory overload"):
            client.complete({})
        client.opener.open.side_effect = HTTPError(client.server, 400, "error", {}, BytesIO(b"context window"))
        with self.assertRaisesRegex(review.ModelCapacity, "context overload"):
            client.complete({})
        with self.assertRaisesRegex(review.ModelCapacity, "request exceeded byte limit"):
            client.complete({"text": "x" * review.REQUEST_BYTES})
        client.opener.open.side_effect = None
        client.opener.open.return_value = BytesIO(b"x" * (review.RESPONSE_BYTES + 1))
        with self.assertRaisesRegex(review.ModelCapacity, "response exceeded byte limit"):
            client.complete({})

    def test_context_overload_reduces_batch_and_oom_pauses_inference(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            write_example(root, read_count=3)
            client = review.LocalModel(review.SERVER, review.MODEL, 1, min_free_percent=0)
            def respond(payload):
                packet = review.json.loads(payload["messages"][1]["content"])
                if len(packet.get("windows", [])) > 1:
                    raise review.ModelCapacity("context overloaded")
                return {"claims": [], "unknowns": ["No direct evidence"]}
            output = StringIO()
            with progress.console(output), patch.object(client, "complete", side_effect=respond) as call:
                self.assertEqual(review.run(root, root / "context", client)["status"], "passed")
            self.assertEqual(call.call_count, 4)
            self.assertIn("0% 0/1 Batch 1/1 · request 4", output.getvalue())
            self.assertIn("100% 1/1 Behavior batches processed", output.getvalue())
            with patch.object(client, "complete", side_effect=review.ModelUnavailable("memory overload")) as call:
                self.assertEqual(review.run(root, root / "oom", client, batch_size=1)["status"], "pending")
            self.assertEqual(call.call_count, 1)


if __name__ == "__main__":
    unittest.main()
