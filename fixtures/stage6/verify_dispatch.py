"""Verify activity receiver dispatch in a completed Stage 6 fixture run."""

import argparse
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    args = parser.parse_args()
    reads = json.loads((args.run / "input-reads.json").read_text(encoding="utf-8"))["reads"]
    value_flow = json.loads((args.run / "value-flow.json").read_text(encoding="utf-8"))
    keys = {read["id"]: read["key"] for read in reads}
    flow = {"org.intenthunter.flow.FlowActivity", "org.intenthunter.flow.FlowAlias"}
    other = {"org.intenthunter.flow.OtherActivity"}
    expected = {
        "flow_dispatch": flow,
        "other_dispatch": other,
        "flow_default_dispatch": flow,
        "other_default_dispatch": other,
        "flow_returned_dispatch": flow,
        "other_returned_dispatch": other,
        "framework_dispatch": flow | other,
        "super_dispatch": {"org.intenthunter.flow.FrameworkOverrideActivity"},
        "cast_dispatch": flow,
    }
    actual = {key: set() for key in expected}
    evidence = {row["id"]: row for row in value_flow["evidence"]}
    label_targets = set()
    for trace in value_flow["traces"]:
        key = keys[trace["read_id"]]
        if key in expected:
            actual[key].update(root["component"] for root in trace["roots"])
        if key == "label":
            for root in trace["roots"]:
                label_targets.update(evidence[item]["target"] for item in root["evidence_ids"])
    if actual != expected:
        raise SystemExit(f"Expected {expected}, got {actual}")
    handlers = {f"Lorg/intenthunter/flow/{name};->receive(Ljava/lang/String;)V"
                for name in ("FirstHandler", "SecondHandler")}
    if not handlers <= label_targets:
        raise SystemExit(f"Missing dispatch candidates for the ambiguous handler: {handlers - label_targets}")


if __name__ == "__main__":
    main()
