import unittest
from unittest.mock import patch

from intent_hunter.report import QUERY_PARAMETER, UsageTree, input_tree, render_input


def method(name):
    return f"Lexample/Activity;->{name}(Ljava/lang/String;)V"


def observed_call(identifier, caller, target, offset, operation="unresolved_call", word=0, reasons=()):
    role = "forwarding" if operation in {"call_argument", "call_return"} else "consumer"
    return {
        "id": f"flow:{identifier}",
        "method_id": caller,
        "instruction_offset": offset,
        "edge_id": f"{caller}@{offset}",
        "target": target,
        "operation": operation,
        "role": "boundary" if reasons else role,
        "opcode": "invoke-static",
        "argument_word": word,
        "reasons": reasons,
    }


class ReportTreeTests(unittest.TestCase):
    def test_keeps_sibling_uses_and_expands_app_calls_under_their_parent(self):
        reader, helper, nested = map(method, ("read", "forward", "show"))
        file_read = "Ljava/nio/file/Files;->readAllBytes(Ljava/nio/file/Path;)[B"
        web_view = "Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V"
        log = "Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I"
        rows = [
            observed_call(1, reader, file_read, 3),
            dict(observed_call(2, reader, web_view, 6, word=1), opcode="invoke-virtual"),
            observed_call(3, reader, log, 9, word=1),
            observed_call(4, reader, helper, 12, operation="call_argument"),
            observed_call(5, helper, nested, 3, operation="call_argument"),
            observed_call(6, nested, log, 9, word=1),
            observed_call(7, nested, log, 9, word=1, reasons=("external_method",)),
        ]
        read = {
            "method_id": reader, "getter": "Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;",
            "key": "payload", "key_status": "known", "receiver_origin": {"kind": "launch_intent"},
            "dex_file": "classes.dex", "instruction_offset": 0,
        }
        evidence = {row["id"]: row for row in rows}
        root = {
            "entry_paths": [{"entry_method": method("onCreate"), "origin": "launch_intent",
                             "calls": [{"target": reader}]}],
            "evidence_ids": list(evidence),
        }
        rendered = [line.text for line in input_tree(read, root, evidence, {})]
        self.assertIn("   ├─ Files.readAllBytes(Path) [arg 1, flow:1]", rendered)
        self.assertIn("   ├─ WebView.loadUrl(String) [URL, guard unverified, flow:2]", rendered)
        self.assertIn("   ├─ Log.d(String, String) [arg 2, flow:3]", rendered)
        self.assertIn("   └─ Activity.forward(String) [arg 1, flow:4]", rendered)
        self.assertIn("      └─ Activity.show(String) [arg 1, flow:5]", rendered)
        self.assertIn("         └─ Log.d(String, String) [arg 2, external method, flow:6]", rendered)

    def test_terminates_cycles_and_does_not_expand_return_only_call(self):
        reader, helper, detached = map(method, ("read", "forward", "detached"))
        log = "Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I"
        tree = UsageTree([
            observed_call(1, reader, helper, 3, operation="call_argument"),
            observed_call(2, helper, reader, 3, operation="call_argument"),
            observed_call(3, reader, helper, 6, operation="call_argument"),
            observed_call(4, reader, detached, 9, operation="call_return", word=None),
            observed_call(5, detached, log, 3, word=1),
        ])
        lines = list(tree.children(reader, ""))
        self.assertEqual(len(lines), 4)
        self.assertIn("(recursive call)", lines[1].text)
        self.assertIn("(continuation shown above)", lines[2].text)
        self.assertIn("tracked return", lines[3].text)
        self.assertEqual(tree.disconnected(reader), [detached])

    def test_keeps_alternate_dispatch_targets_and_limits_tree_size(self):
        reader, first, second = map(method, ("read", "first", "second"))
        rows = [
            observed_call(1, reader, first, 3, operation="call_argument"),
            observed_call(2, reader, second, 3, operation="call_argument"),
        ]
        self.assertEqual(sum("possible dispatch target" in line.text for line in UsageTree(rows).children(reader, "")), 2)
        with patch("intent_hunter.report.TREE_NODE_LIMIT", 1):
            lines = list(UsageTree(rows).children(reader, ""))
        self.assertEqual(len(lines), 2)
        self.assertIn("More tracked operations in evidence JSON", lines[1].text)

    def test_renders_verified_guard_and_escapes_recovered_query_key(self):
        reader = method("read")
        predicate = "Lexample/Activity;->shouldDisplay(Ljava/lang/String;)Z"
        web_view = "Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V"
        rows = [
            dict(observed_call(1, reader, QUERY_PARAMETER, 3), opcode="invoke-virtual"),
            dict(observed_call(2, reader, QUERY_PARAMETER, 5), opcode="invoke-virtual"),
            observed_call(3, reader, predicate, 6, operation="call_argument"),
            dict(observed_call(4, reader, web_view, 9, word=1), opcode="invoke-virtual"),
            dict(observed_call(5, reader, web_view, 12, word=1), opcode="invoke-virtual"),
        ]
        annotations = {
            f"{reader}@3": {"query_parameter": 'a<&>"', "guards": []},
            f"{reader}@9": {"query_parameter": None, "guards": [
                {"edge_id": f"{reader}@6", "target": predicate, "outcome": True}
            ]},
        }
        read = {
            "method_id": reader, "getter": "Landroid/content/Intent;->getData()Landroid/net/Uri;",
            "key": None, "key_status": "not_applicable", "receiver_origin": {"kind": "launch_intent"},
            "dex_file": "classes.dex", "instruction_offset": 0,
        }
        evidence = {row["id"]: row for row in rows}
        root = {"entry_paths": [], "evidence_ids": list(evidence)}
        html = "\n".join(render_input(read, root, evidence, annotations))
        self.assertIn('<span class="input">├─ Uri.getQueryParameter(&quot;a&lt;&amp;&gt;', html)
        self.assertIn("Uri.getQueryParameter(String)", html)
        self.assertIn('<span class="destination">├─ WebView.loadUrl(String) [URL, '
                      "guard Activity.shouldDisplay(String) = true, flow:4]", html)
        self.assertIn('<span class="destination uncertain">└─ WebView.loadUrl(String) '
                      "[URL, guard unverified, flow:5]", html)


if __name__ == "__main__":
    unittest.main()
