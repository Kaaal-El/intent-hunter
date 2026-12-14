"""Validate static and review references and assemble the final reports."""

from collections import Counter, defaultdict, deque
from html import escape
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from typing import NamedTuple
from urllib.parse import quote

from . import review
from .graph import read_artifact


class ReportError(ValueError):
    pass


REPORT_FILENAME = "report.html"


def relative(path, out):
    return Path(os.path.relpath(path.resolve(), out.resolve())).as_posix()


def review_file(directory, path):
    candidate = (directory / path).resolve()
    if not candidate.is_relative_to(directory.resolve()):
        raise ReportError(f"Review file is outside its directory: {path}")
    return read_artifact(candidate)


def load_annotations(index_path, out, apk_hash, chains):
    if index_path is None:
        return {"status": "not_run", "windows": 0, "passed_queries": 0, "pending_queries": 0,
                "static_results": 0, "model_results": 0}, {}

    index = read_artifact(index_path)
    directory = index_path.parent
    agents = index["agents"]
    if (index["schema_version"] != 1 or index["apk_sha256"] != apk_hash
            or set(agents) != set(review.QUESTIONS) or len(agents) != len(review.QUESTIONS)
            or not isinstance(index["windows"], list)):
        raise ReportError("Expected a version 1 combined review index for this APK")

    annotations = defaultdict(list)
    skipped_requests = defaultdict(list)
    seen = set()
    covered = defaultdict(set)
    counts = Counter()
    for job in index["windows"]:
        chain_id, number = job["chain_id"], job["window"]
        chain, segments = chains[chain_id]
        if (type(number) is not int or number < 1 or (chain_id, number) in seen
                or job["component"] != chain["component"] or job["read_id"] != chain["read"]["id"]
                or set(job["results"]) != set(agents)):
            raise ReportError(f"Invalid review window {chain_id}/{number}")
        seen.add((chain_id, number))
        if number == 1:
            if review_file(directory, f"{chain_id}/chain.json") != chain:
                raise ReportError(f"Mismatched review chain {chain_id}")

        window = {"window": number, "results": {}}
        for agent in review.QUESTIONS:
            entry = job["results"][agent]
            status, path = entry["status"], entry["path"]
            if status not in ("passed", "pending") or (path is None and status == "passed"):
                raise ReportError(f"Invalid {agent} status for {chain_id}/{number}")
            result = {"status": status, "artifact": None}
            if status == "pending":
                result["diagnostic"] = entry["diagnostic"]
            if "model_request" in entry:
                request = entry["model_request"]
                if (agent != "behavior" or status != "pending" or path is None
                        or type(request) is not int or not 1 <= request <= index["model_request_count"]):
                    raise ReportError(f"Invalid model request number for {chain_id}/{number}")
                result["model_request"] = request
            if path is not None:
                match = re.fullmatch(rf"{chain_id}/{number}/{agent}-([0-9a-f]{{64}})\.json", path)
                if not match:
                    raise ReportError(f"Invalid review result path: {path}")
                saved = review_file(directory, path)
                identity = {"schema_version": 1, "chain_id": chain_id, "window": number, "agent": agent,
                            "component": job["component"], "read_id": job["read_id"],
                            "request_sha256": match[1], "status": status}
                source = saved["source"]
                if (any(saved[key] != value for key, value in identity.items())
                        or source not in ("static", "model") or (agent == "usage" and source != "static")):
                    raise ReportError(f"Mismatched review result: {path}")
                allowed = window_evidence(saved["segments"], segments)
                covered[chain_id, agent].update(allowed)
                allowed.add(job["read_id"])
                if sorted(allowed) != saved["evidence_ids"]:
                    raise ReportError(f"Mismatched evidence IDs in {path}")
                result.update(artifact=relative(directory / path, out), source=source)
                if status == "passed":
                    result.update(review.validate(saved["result"], agent, allowed))
                    counts[source] += 1
                elif (saved["diagnostic"] != result["diagnostic"]
                      or saved.get("model_request") != result.get("model_request")):
                    raise ReportError(f"Mismatched pending diagnostic in {path}")
            if "model_request" in result:
                skipped_requests[result["model_request"]].append({
                    "component": job["component"], "read_id": job["read_id"], "window": number,
                    "diagnostic": result["diagnostic"], "artifact": result["artifact"],
                })
            counts[status] += 1
            window["results"][agent] = result
        annotations[chain_id].append(window)

    status = "pending" if counts["pending"] else "passed"
    if (index["status"] != status or annotations.keys() != chains.keys()
            or index["review_graph_count"] != len(chains)):
        raise ReportError("Review index does not cover the current analysis")
    for chain_id, windows in annotations.items():
        windows.sort(key=lambda window: window["window"])
        evidence_ids = set().union(*chains[chain_id][1].values())
        if (any(item["window"] != number for number, item in enumerate(windows, start=1))
                or covered[chain_id, "usage"] != evidence_ids):
            raise ReportError(f"Incomplete review windows for {chain_id}")

    return {"status": status, "model": index["model"], "index": relative(index_path, out),
            "windows": len(seen), "passed_queries": counts["passed"],
            "pending_queries": counts["pending"], "static_results": counts["static"],
            "model_results": counts["model"], "skipped_model_requests": [
                {"request": number, "skipped_windows": skipped_requests[number]}
                for number in sorted(skipped_requests)
            ]}, annotations


def segment_key(segment):
    return review.encode({key: value for key, value in segment.items() if key != "evidence_ids"})


def window_evidence(window, segments):
    allowed = set()
    for segment in window:
        ids = set(segment["evidence_ids"])
        parent = segments.get(segment_key(segment))
        if parent is None or not ids <= parent:
            raise ReportError("Review window references an unknown segment or evidence record")
        allowed.update(ids)
    return allowed


def uses_from(reader, segments):
    outgoing = defaultdict(list)
    consumers = defaultdict(list)
    boundaries = []
    for segment in segments:
        if "call_site" in segment:
            caller, target = segment["caller"], segment["candidate"]
            outgoing[caller].append((target, segment["call_site"], [row["id"] for row in segment["evidence"]]))
        if segment.get("boundary") or segment.get("unresolved_dispatch"):
            boundaries.append(review.segment_references([segment])[0])
        for row in segment["evidence"]:
            if row["role"] == "consumer":
                consumers[row["method_id"]].append(row["id"])

    parents = {reader: None}
    queue = deque([reader])
    while queue:
        caller = queue.popleft()
        for target, edge, ids in outgoing[caller]:
            if target not in parents:
                parents[target] = (caller, {"edge_id": edge, "target": target, "evidence_ids": ids})
                queue.append(target)

    uses = []
    for method, ids in consumers.items():
        route = None
        if method in parents:
            route = []
            current = method
            while parents[current] is not None:
                current, link = parents[current]
                route.append(link)
            route.reverse()
        uses.append({"method_id": method, "calls_from_reader": route, "evidence_ids": ids})
    return uses, boundaries


def coverage_for(flow, methods, edges, roots):
    coverage = review.index_by(flow["root_coverage"], "component")
    focused = flow.get("scope") == "incoming_activity_intents"
    if ((not focused and coverage.keys() != roots.keys())
            or (focused and not coverage.keys() <= roots.keys())):
        raise ReportError("Call graph and value-flow coverage roots differ")
    for component, root in roots.items():
        if component not in coverage:
            continue
        recorded = coverage[component]
        if (root["traversal_status"] != "complete"
                or any(method not in methods for method in root["reachable_method_ids"])
                or recorded["entry_method_ids"] != root["entry_method_ids"]
                or recorded["reachable_methods"] != len(root["reachable_method_ids"])
                or recorded["mapped_call_sites"] != len(root["edge_ids"])):
            raise ReportError(f"Mismatched coverage for {component}")
        unresolved = {edge for edge in root["edge_ids"] if edges[edge]["unresolved"]}
        callbacks = [callback for callback in root["callbacks"] if callback["status"] != "resolved"]
        if set(recorded["unresolved_edge_ids"]) != unresolved or recorded["unresolved_callbacks"] != callbacks:
            raise ReportError(f"Mismatched coverage gaps for {component}")
        reasons = Counter(reason for edge in recorded["unresolved_edge_ids"] for reason in edges[edge]["unresolved"])
        yield {**recorded, "type": root["type"], "implementation": root["implementation"],
               "unresolved_edge_reasons": dict(sorted(reasons.items()))}


def assemble(folder, out, index_path=None, expected_hash=None):
    try:
        graph, reads, flow = review.load_inputs(folder, expected_hash)
        apk_hash = graph["apk_sha256"]
        edges = review.index_by(graph["edges"], "id")
        methods = review.index_by(graph["methods"], "id")
        roots = review.index_by(graph["roots"], "component")
        for edge in edges.values():
            if edge["caller"] not in methods or any(target not in methods for target in edge["targets"]):
                raise ReportError(f"Unknown method in call site {edge['id']}")
        coverage = list(coverage_for(flow, methods, edges, roots))
        evidence = review.index_by(flow["evidence"], "id")
        for row in evidence.values():
            if row["method_id"] not in methods:
                raise ReportError(f"Unknown method in value-flow evidence {row['id']}")
            if row["edge_id"] is not None:
                site = edges[row["edge_id"]]["site"]
                if any(site[key] != row[key] for key in ("dex_file", "instruction_offset", "file_offset")):
                    raise ReportError(f"Mismatched call location for {row['id']}")
        inputs = {read["id"]: {"read": read, "roots": []} for read in reads["reads"]}
        root_edges = {component: set(root["edge_ids"]) for component, root in roots.items()}
        for item in inputs.values():
            read = item["read"]
            edge = edges[read["edge_id"]]
            if (edge["caller"] != read["method_id"]
                    or any(edge["site"][key] != read[key] for key in ("dex_file", "instruction_offset", "file_offset"))
                    or any(read["edge_id"] not in root_edges[root] for root in read["roots"])):
                raise ReportError(f"Mismatched getter call for {read['id']}")

        chains = {}
        for metadata, segments in review.chains(graph, reads, flow):
            chain_id = review.fingerprint([apk_hash, metadata, segments])
            references = review.segment_references(segments)
            uses, gaps = uses_from(metadata["read"]["method_id"], segments)
            ids = list(dict.fromkeys(identifier for segment in references for identifier in segment["evidence_ids"]))
            bound = [identifier for identifier in ids if evidence[identifier]["role"] == "boundary"]
            calls = [{"edge_id": edge, "target": target} for edge, target in metadata["representative_entry_calls"]]
            paths = metadata.get("entry_paths", [{"entry_method": metadata["entry_method"], "origin": None,
                                                  "calls": calls}])
            entry = {"component": metadata["component"], "entry_paths": paths, "evidence_ids": ids,
                     "consumer_paths": uses, "boundaries": bound, "segment_gaps": gaps, "review": []}
            inputs[metadata["read"]["id"]]["roots"].append(entry)
            if index_path is not None:
                chain = {"schema_version": 1, "apk_sha256": apk_hash, **metadata, "segments": references}
                chain["representative_entry_calls"] = [list(pair) for pair in chain["representative_entry_calls"]]
                allowed = {segment_key(ref): set(ref["evidence_ids"]) for ref in references}
                # Split review windows also represent upstream calls as standalone segments.
                allowed.update({segment_key({"entry_call": edge, "candidate": target}): set()
                                for edge, target in metadata["representative_entry_calls"]})
                chains[chain_id] = (chain, allowed)

        report_calls = {}
        for identifier, facts in flow.get("report_calls", {}).items():
            edge = edges[identifier]
            key = facts["query_parameter"]
            if key is not None and (type(key) is not str or edge["site"]["target_method"] != QUERY_PARAMETER):
                raise ReportError(f"Invalid query parameter annotation for {identifier}")
            guards = []
            for guard in facts["guards"]:
                predicate = edges[guard["edge_id"]]
                target = predicate["site"]["target_method"]
                if (type(guard["outcome"]) is not bool or edge["site"]["target_method"] not in DESTINATIONS
                        or predicate["caller"] != edge["caller"] or not target or not target.endswith(")Z")):
                    raise ReportError(f"Invalid guard annotation for {identifier}")
                guards.append({**guard, "target": target})
            report_calls[identifier] = {"query_parameter": key, "guards": guards}

        summary, annotations = load_annotations(index_path, out, apk_hash, chains)
        for chain_id, windows in annotations.items():
            chain = chains[chain_id][0]
            entry = next(root for root in inputs[chain["read"]["id"]]["roots"]
                         if root["component"] == chain["component"])
            entry["review"] = windows
            entry["review_chain"] = relative(index_path.parent / chain_id / "chain.json", out)

        artifact = {"schema_version": 1, "apk_sha256": apk_hash, "scope": flow.get("scope", "reachable_reads"),
                "artifacts": {name: relative(folder / name, out) for name in
                              ("call-graph.json", "input-reads.json", "value-flow.json")},
                "local_review": summary, "root_coverage": coverage, "limitations": flow["limitations"],
                "inputs": list(inputs.values()), "evidence": list(evidence.values())}
        if report_calls:
            artifact["report_calls"] = report_calls
        return artifact
    except (review.ReviewError, KeyError, TypeError, AttributeError, UnicodeError, json.JSONDecodeError) as error:
        raise ReportError(f"Invalid report inputs: {error}") from error


def link(label, path):
    return f'<a href="{quote(path, safe="/")}">{escape(label)}</a>'


DEX_PRIMITIVES = dict(zip("ZBCSIJFD", ("boolean", "byte", "char", "short", "int", "long", "float", "double")))
DEX_PARAMETERS = re.compile(r"\[*(?:L[^;]+;|[ZBCSIJFD])")
DEX_METHOD = re.compile(r"(?:(L[^;]+;)->)?([^()]+)\(([^()]*)\)(?:\[*(?:L[^;]+;|[ZBCSIJFDV]))")


def java_type(descriptor):
    base = descriptor.lstrip("[")
    if base.startswith("L"):
        name = base[1:-1].rsplit("/", 1)[-1].replace("$", ".")
    else:
        name = DEX_PRIMITIVES[base]
    return name + "[]" * (len(descriptor) - len(base))


def java_call(method, *, local_owner=None, key=None):
    match = DEX_METHOD.fullmatch(method)
    if match is None:
        return method
    owner, name, parameters = match.groups()
    arguments = [java_type(parameter) for parameter in DEX_PARAMETERS.findall(parameters)]
    if key is not None and arguments and arguments[0] == "String":
        arguments[0] = json.dumps(key, ensure_ascii=False)
    arguments = ", ".join(arguments)
    if name == "<init>" and owner:
        return f"new {java_type(owner)}({arguments})"
    if name == "<clinit>" and owner:
        return f"{java_type(owner)} static initializer"
    prefix = f"{java_type(owner)}." if owner and owner != local_owner else ""
    return f"{prefix}{name}({arguments})"


COMMON_PLUMBING = {"length", "charAt", "append", "toString", "subSequence", "hashCode", "getClass"}
PLUMBING_OWNERS = {"Ljava/lang/String;", "Ljava/lang/CharSequence;", "Ljava/lang/StringBuilder;",
                   "Ljava/lang/StringBuffer;", "Ljava/lang/Object;", "Landroid/net/Uri;"}
TREE_NODE_LIMIT = 64
TREE_DEPTH_LIMIT = 8
QUERY_PARAMETER = "Landroid/net/Uri;->getQueryParameter(Ljava/lang/String;)Ljava/lang/String;"
DESTINATIONS = {
    "Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V": ("URL",),
    "Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;Ljava/util/Map;)V": ("URL", "headers"),
    "Landroid/webkit/WebView;->postUrl(Ljava/lang/String;[B)V": ("URL", "request body"),
    "Landroid/webkit/WebView;->evaluateJavascript(Ljava/lang/String;Landroid/webkit/ValueCallback;)V":
        ("JavaScript", "result callback"),
}


class TreeLine(NamedTuple):
    text: str
    tone: str = ""


def operation_text(row):
    operation = row["operation"]
    opcode, target = row["opcode"], row["target"]
    if operation in {"field_read", "field_write", "field_receiver"}:
        field = re.fullmatch(r"(L[^;]+;)->([^:]+):.+", target or "")
        name = f"{java_type(field[1])}.{field[2]}" if field else "field"
        if operation == "field_receiver":
            return f"Accesses {name} on tracked receiver"
        return f"{'Writes' if operation == 'field_write' else 'Reads'} {name}"
    if operation == "return":
        return "Returns tracked value"
    if operation == "derived_instruction":
        return f"Transforms tracked value ({opcode})"
    if operation == "instruction" and row["role"] == "consumer":
        if opcode.endswith("-switch"):
            return "Switch on tracked value"
        if opcode in {"if-eqz", "if-nez"}:
            return "Compare tracked value with zero or null"
        if opcode.startswith("if-"):
            return "Compare tracked value"
        return f"Uses tracked value ({opcode})"
    if row["role"] == "boundary":
        return "Tracking stops"
    return None


def tracked_operand(row):
    word = row["argument_word"]
    method = DEX_METHOD.fullmatch(row["target"] or "")
    opcode = row["opcode"].split("/", 1)[0]
    if word is None or method is None or opcode not in {
        "invoke-static", "invoke-virtual", "invoke-interface", "invoke-super", "invoke-direct"
    }:
        return ""
    if opcode != "invoke-static":
        if word == 0:
            return "receiver"
        word -= 1
    for index, parameter in enumerate(DEX_PARAMETERS.findall(method[3]), start=1):
        width = 2 if parameter in {"J", "D"} else 1
        if word < width:
            destination = DESTINATIONS.get(row["target"], ())
            return destination[index - 1] if index <= len(destination) else f"arg {index}"
        word -= width
    return ""


def trace_operations(rows):
    """Group observations for the same call without merging call sites or dispatch candidates."""
    methods = defaultdict(dict)
    for row in rows:
        operation, target = row["operation"], row["target"]
        if operation == "input_read":
            continue
        if row["edge_id"] is not None:
            method = DEX_METHOD.fullmatch(target or "")
            if method and method[1] in PLUMBING_OWNERS and method[2] in COMMON_PLUMBING:
                continue
            key = row["instruction_offset"], row["edge_id"], target or ""
        elif operation_text(row) is not None:
            key = row["instruction_offset"], operation, target or ""
        else:
            continue
        methods[row["method_id"]].setdefault(key, []).append(row)
    return {method: [group for _, group in sorted(groups.items())] for method, groups in methods.items()}


def operation_node(rows, candidates, annotations, tracked_calls):
    row = rows[0]
    is_call = row["edge_id"] is not None
    target = row["target"]
    facts = annotations.get(row["edge_id"], {})
    label = java_call(target, key=facts.get("query_parameter")) if is_call and target else (
        operation_text(row) or "Unresolved call"
    )
    details = list(dict.fromkeys(operand for row in rows if (operand := tracked_operand(row))))
    operations = {row["operation"] for row in rows}
    child = target if "call_argument" in operations else None
    alternate = child is not None and candidates[row["edge_id"]] > 1
    if alternate:
        details.append("possible dispatch target")
    if operations & {"call_return", "modeled_return"}:
        details.append("tracked return")
    reasons = dict.fromkeys(reason for row in rows for reason in row["reasons"])
    if reasons:
        details.extend(reason.replace("_", " ") for reason in reasons)
    tone = "uncertain" if alternate or set(reasons) - {"external_method"} else ""
    if target in DESTINATIONS:
        tone = "destination"
        guard = next((guard for guard in facts.get("guards", []) if guard["edge_id"] in tracked_calls), None)
        if guard is None:
            details.append("guard unverified")
            tone = "destination uncertain"
        else:
            outcome = str(guard["outcome"]).lower()
            details.append(f"guard {java_call(guard['target'])} = {outcome}")
    elif target == QUERY_PARAMETER:
        tone = "input"
    details.append(row["id"])
    return TreeLine(f"{label} [{', '.join(details)}]", tone), child


def branch_node(label, prefix, last, tone=""):
    connector = "└─ " if last else "├─ "
    return TreeLine(prefix + connector + label.replace("\n", "\\n").replace("\r", "\\r"), tone)


class UsageTree:
    def __init__(self, rows, annotations=None):
        rows = list(rows)
        annotations = annotations or {}
        tracked_calls = {row["edge_id"] for row in rows if row["argument_word"] is not None}
        self.branches = {}
        for method, groups in trace_operations(rows).items():
            candidates = Counter(group[0]["edge_id"] for group in groups
                                 if any(row["operation"] == "call_argument" for row in group))
            self.branches[method] = [operation_node(group, candidates, annotations, tracked_calls) for group in groups]
        self.expanded = set()
        self.remaining = TREE_NODE_LIMIT

    def children(self, method, prefix, active=()):
        self.expanded.add(method)
        active = (*active, method)
        branches = self.branches.get(method, [])
        for index, (line, child) in enumerate(branches):
            if not self.remaining:
                yield branch_node("More tracked operations in evidence JSON", prefix, True)
                return
            self.remaining -= 1
            label, tone = line
            last = index == len(branches) - 1
            if child in active:
                label += " (recursive call)"
            elif child in self.expanded:
                label += " (continuation shown above)"
            elif child in self.branches and len(active) >= TREE_DEPTH_LIMIT:
                label += " (deeper calls in evidence JSON)"
            yield branch_node(label, prefix, last, tone)
            if child in self.branches and child not in active and child not in self.expanded:
                if len(active) < TREE_DEPTH_LIMIT and self.remaining:
                    yield from self.children(child, prefix + ("   " if last else "│  "), active)
                elif len(active) < TREE_DEPTH_LIMIT:
                    yield branch_node("More tracked operations in evidence JSON",
                                      prefix + ("   " if last else "│  "), True)

    def disconnected(self, reader):
        reachable = {reader}
        pending = [reader]
        while pending:
            for _, child in self.branches.get(pending.pop(), []):
                if child is not None and child not in reachable:
                    pending.append(child)
                    reachable.add(child)
        return [method for method in self.branches if method not in reachable]


def input_tree(read, root, evidence, annotations):
    reader = read["method_id"]
    getter = java_call(read["getter"], key=read["key"])
    tree = UsageTree((evidence[identifier] for identifier in root["evidence_ids"]), annotations)
    routes = set()
    for path in root["entry_paths"]:
        methods = (path["entry_method"], *(call["target"] for call in path["calls"]))
        if methods[-1] == reader:
            origin = path["origin"] or read["receiver_origin"]["kind"]
            routes.add((origin, methods))
    ordered = sorted(routes, key=lambda item: (len(item[1]), item))
    if not ordered:
        ordered = [("", (reader,))]
    for index, (origin, methods) in enumerate(ordered[:3]):
        names = [java_call(method) for method in methods]
        if len(names) > 4:
            names = [*names[:2], f"{len(names) - 3} intermediate calls", names[-1]]
        if index == 0:
            location = f"{read['dex_file']}@{read['instruction_offset']}"
            names[-1] += f" reads {getter} [{location}]"
        else:
            names[-1] += " (same reader)"
        if origin:
            label = {"launch_intent": "Launch", "redelivered_intent": "Redelivery"}.get(
                origin, origin.replace("_", " ").capitalize()
            )
            names[0] = f"{label} · {names[0]}"
        yield TreeLine(names[0], "input" if index == 0 and len(names) == 1 else "")
        for depth, name in enumerate(names[1:], start=1):
            tone = "input" if index == 0 and depth == len(names) - 1 else ""
            yield branch_node(name, "   " * (depth - 1), True, tone)
        if index == 0:
            prefix = "   " * (len(names) - 1)
            if reader in tree.branches:
                yield from tree.children(reader, prefix)
            else:
                yield branch_node("No downstream operation summarized", prefix, True)
    if len(ordered) > 3:
        yield TreeLine(f"{len(ordered) - 3} more entry paths in evidence JSON")
    detached = tree.disconnected(reader)
    if detached:
        yield TreeLine("")
        yield TreeLine("Other tracked methods (call route from reader unresolved)", "uncertain")
        for method in detached:
            if method in tree.expanded:
                continue
            if not tree.remaining:
                yield TreeLine("More tracked methods in evidence JSON")
                break
            tree.remaining -= 1
            yield TreeLine(java_call(method))
            yield from tree.children(method, "")


HTML_START = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Intent usage report</title>
<style>
:root { color-scheme: light dark; --ink:#192536; --paper:#f3f6fa; --surface:#fff;
  --border:#d4dce7; --blue:#124f9b; --purple:#662c9a; --amber:#8a4b00;
  --blue-bg:#edf5ff; --purple-bg:#f6effc; --amber-bg:#fff4dc; }
@media (prefers-color-scheme: dark) {
  :root { --ink:#e1e9f5; --paper:#111723; --surface:#181f2d; --border:#39465b;
    --blue:#9ccaff; --purple:#dbb7ff; --amber:#ffcc7e;
    --blue-bg:#192d48; --purple-bg:#302243; --amber-bg:#392b17; }
}
* { box-sizing:border-box; }
body { margin:0; background:var(--paper); color:var(--ink); font:1rem/1.55 system-ui,sans-serif; }
main { max-width:75rem; margin:auto; padding:clamp(1rem,4vw,3rem); }
h1 { margin:0 0 .4rem; font-size:clamp(1.8rem,5vw,2.75rem); line-height:1.15; }
h2, h3 { overflow-wrap:anywhere; }
h2 { margin-top:2rem; }
h3 { margin:0 0 .7rem; font-size:1rem; }
a { color:var(--blue); }
article { background:var(--surface); border:1px solid var(--border); border-radius:.65rem;
  margin:.75rem 0; padding:clamp(.65rem,2vw,1.1rem); }
pre { margin:0; font: .875rem/1.55 ui-monospace,SFMono-Regular,Consolas,monospace;
  white-space:pre-wrap; overflow-wrap:anywhere; tab-size:2; }
.input { color:var(--blue); background:var(--blue-bg); }
.destination { color:var(--purple); background:var(--purple-bg); font-weight:650; }
.uncertain { color:var(--amber); background:var(--amber-bg); }
.destination.uncertain { color:var(--purple); border-inline-end:.2em solid var(--amber); }
.ai-summary { margin-top:1rem; overflow-wrap:anywhere; }
.ai-summary ul { margin:.35rem 0 0; }
.flow-summary { margin:1rem 0 0; overflow-wrap:anywhere; }
</style>
</head>
<body><main>"""


def flow_summary(read, root, evidence, annotations):
    reader = read["method_id"]
    getter = java_call(read["getter"], key=read["key"])
    routes = [path for path in root["entry_paths"]
              if (path["calls"][-1]["target"] if path["calls"] else path["entry_method"]) == reader]
    entries = list(dict.fromkeys(path["entry_method"] for path in routes))
    source = f"{java_call(reader)} reads {getter}"
    if entries and entries != [reader]:
        callbacks = " or ".join(java_call(entry) for entry in entries[:2])
        if len(entries) > 2:
            callbacks += " or another entry callback"
        source += f" on the path from {callbacks}"

    returns = {evidence[identifier]["edge_id"] for identifier in root["evidence_ids"]
               if evidence[identifier]["operation"] == "modeled_return"}
    candidates = []
    for use in root["consumer_paths"]:
        calls = use["calls_from_reader"]
        linked = calls is not None and all(
            any(evidence[identifier]["operation"] == "call_argument" for identifier in call["evidence_ids"])
            for call in calls
        )
        for identifier in use["evidence_ids"]:
            row = evidence[identifier]
            target = row["target"]
            operation = row["operation"]
            if operation in {"getter_receiver", "modeled_call", "unresolved_call"} and target:
                priority = 0 if target in DESTINATIONS else 1
                if priority and (row["edge_id"] in returns or operation == "getter_receiver"):
                    priority = 3
            elif operation_text(row):
                priority = 2
            else:
                continue
            candidates.append(((not linked, priority, -len(calls or ())), row, calls))

    if not candidates:
        return f"{source}. No downstream sink was identified."

    (unlinked, priority, _), row, calls = min(candidates, key=lambda candidate: candidate[0])
    target = row["target"]
    method = java_call(row["method_id"])
    if priority in {0, 1, 3}:
        key = annotations.get(row["edge_id"], {}).get("query_parameter")
        destination = java_call(target, key=key)
        operand = tracked_operand(row)
        use = f"reaches {destination}"
        if operand in DESTINATIONS.get(target, ()):
            use += f" as the {operand}"
    else:
        use = f"is used in a local operation ({operation_text(row).lower()})"

    if unlinked:
        return f"{source}. In {method}, the value {use}. The route from the reader is unresolved."
    if calls:
        helpers = [java_call(call["target"]) for call in calls]
        if len(helpers) > 2:
            helpers = [helpers[0], "intermediate calls", helpers[-1]]
        use = f"passes through {', then '.join(helpers)} and {use}"
    return f"{source}. The tracked value {use}."


def render_ai_summary(windows):
    observations = {}
    for window in windows:
        result = window["results"]["behavior"]
        if result["status"] != "passed" or result["source"] != "model":
            continue
        for claim in result["claims"]:
            observations.setdefault((claim["category"].capitalize(), claim["statement"]), result["artifact"])
        for unknown in result["unknowns"]:
            observations.setdefault(("Unknown", unknown), result["artifact"])
    if observations:
        yield '<details class="ai-summary"><summary>AI behavior observations</summary><ul>'
        for (category, statement), artifact in observations.items():
            citation = link("Review evidence", artifact)
            yield f"<li><strong>{escape(category)}</strong> · {escape(statement)} ({citation})</li>"
        yield "</ul></details>"


def render_input(read, root, evidence, annotations):
    source = escape(java_call(read["getter"], key=read["key"]))
    if read["key_status"] == "unknown":
        source += " (key unresolved)"
    yield f"<article><h3><code>{source}</code></h3>"
    rendered = []
    for text, tone in input_tree(read, root, evidence, annotations):
        escaped = escape(text)
        rendered.append(f'<span class="{tone}">{escaped}</span>' if tone else escaped)
    yield "<pre><code>" + "\n".join(rendered) + "</code></pre>"
    yield from render_ai_summary(root["review"])
    summary = escape(flow_summary(read, root, evidence, annotations))
    yield f'<p class="flow-summary"><strong>Flow summary</strong> · {summary}</p>'
    yield "</article>"


def render(artifact):
    inputs = artifact["inputs"]
    linked = sum(bool(item["roots"]) for item in inputs)
    coverage = artifact["root_coverage"]
    summary = artifact["local_review"]
    evidence = {row["id"]: row for row in artifact["evidence"]}
    by_component = defaultdict(list)
    for item in inputs:
        for root in item["roots"]:
            by_component[root["component"]].append((item["read"], root))
    annotations = artifact.get("report_calls", {})
    details = link("Evidence JSON", "intent-usage.json")
    scope = "activity or alias" if len(coverage) == 1 else "activities and aliases"
    lines = [
        HTML_START,
        "<h1>Intent usage report</h1>",
        f"<p>Linked {linked} of {len(inputs)} detected reads across {len(coverage)} scanned exported {scope}. "
        f"{details} contains full paths, coverage gaps, and model observations.</p>",
    ]
    for root in coverage:
        component = root["component"]
        heading = f"<code>{escape(component)}</code>"
        if root["type"] == "activity-alias":
            heading += f" (alias of <code>{escape(root['implementation'])}</code>)"
        lines.append(f"<section><h2>{heading}</h2>")
        traces = by_component[component]
        if not traces:
            lines.append("<p>No linked input traces were found.</p>")
        for read, entry in traces:
            lines.extend(render_input(read, entry, evidence, annotations))
        lines.append("</section>")

    lines.append("<section><h2>Coverage</h2><ul>")
    lines.append("<li>Sibling branches show separate observed uses. App branches show possible tracked calls "
                 "within the same read trace. Argument numbers identify tracked positions.</li>")
    lines.append("<li>Guard labels identify a verified branch outcome in the caller. Runtime reachability "
                 "requires verification.</li>")
    if not linked and not coverage:
        lines.append("<li>No linked input traces were found.</li>")
    for root in coverage:
        sites = len(root["unresolved_edge_ids"])
        callbacks = len(root["unresolved_callbacks"])
        if sites or callbacks:
            component = escape(root["component"])
            lines.append(f"<li><code>{component}</code> has {sites:,} unresolved calls "
                         f"and {callbacks:,} unresolved callbacks.</li>")
    if summary["status"] == "not_run":
        lines.append("<li>Local review was not run.</li>")
    else:
        index = link("Local review", summary["index"])
        pending = summary["pending_queries"]
        if pending:
            queries = "query" if pending == 1 else "queries"
            lines.append(f"<li>{index} has {pending} pending {queries}. Diagnostics are in the evidence JSON.</li>")
        elif summary["model"] is None:
            lines.append(f'<li>{link("Static review", summary["index"])} completed.</li>')
        elif not summary["model_results"]:
            lines.append(f"<li>{index} completed with static results only.</li>")
        else:
            lines.append(f"<li>{index} completed using <code>{escape(summary['model'])}</code>.</li>")
    lines.append("</ul></section></main></body></html>")
    return "\n".join(lines) + "\n"


def run(folder, out, index_path=None, expected_hash=None):
    artifact = assemble(folder, out, index_path, expected_hash)
    html = render(artifact)
    out.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(dir=out, mode="w", encoding="utf-8", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(html)
        review.save(out / "intent-usage.json", artifact)
        return temporary.replace(out / REPORT_FILENAME)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
