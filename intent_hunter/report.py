"""Validate static and review references and assemble the final reports."""

from collections import Counter, defaultdict, deque
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from urllib.parse import quote

from . import review
from .graph import read_artifact


class ReportError(ValueError):
    pass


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

        summary, annotations = load_annotations(index_path, out, apk_hash, chains)
        for chain_id, windows in annotations.items():
            chain = chains[chain_id][0]
            entry = next(root for root in inputs[chain["read"]["id"]]["roots"]
                         if root["component"] == chain["component"])
            entry["review"] = windows
            entry["review_chain"] = relative(index_path.parent / chain_id / "chain.json", out)

        return {"schema_version": 1, "apk_sha256": apk_hash, "scope": flow.get("scope", "reachable_reads"),
                "artifacts": {name: relative(folder / name, out) for name in
                              ("call-graph.json", "input-reads.json", "value-flow.json")},
                "local_review": summary, "root_coverage": coverage, "limitations": flow["limitations"],
                "inputs": list(inputs.values()), "evidence": list(evidence.values())}
    except (review.ReviewError, KeyError, TypeError, AttributeError, UnicodeError, json.JSONDecodeError) as error:
        raise ReportError(f"Invalid report inputs: {error}") from error


def code(value):
    value = str(value).replace("\n", "\\n").replace("\r", "\\r")
    runs = re.findall(r"`+", value)
    if not runs:
        return f"`{value}`"
    fence = "`" * (1 + max(map(len, runs)))
    return f"{fence} {value} {fence}"


def link(label, path):
    return f"[{label}]({quote(path, safe='/')})"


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


def java_path(methods, local_owner):
    return " → ".join(code(java_call(method, local_owner=local_owner)) for method in methods)


def render_uses(root, reader, evidence):
    owner = reader.split("->", 1)[0]
    for use in root["consumer_paths"]:
        calls = use["calls_from_reader"]
        targets = defaultdict(list)
        for identifier in use["evidence_ids"]:
            row = evidence[identifier]
            if row["edge_id"] is not None and row["target"] is not None:
                targets[row["target"]].append(row)
        if not targets and not calls and use["method_id"] == reader:
            continue
        prefix = [call["target"] for call in calls or []]
        if calls is None:
            prefix = [use["method_id"]]
        destinations = []
        for target, rows in targets.items():
            ids = ", ".join(dict.fromkeys(row["id"] for row in rows))
            destinations.append(f"{code(java_call(target, local_owner=owner))} ({ids})")
        label = java_path(prefix, owner)
        if destinations:
            label += (" → " if label else "") + ", ".join(destinations)
        if calls is None:
            label += " (call route unresolved)"
        if label:
            yield f"- {label}"


def render_behavior(root):
    seen = set()
    for window in root["review"]:
        behavior = window["results"]["behavior"]
        if behavior["status"] != "passed" or behavior.get("source") != "model":
            continue
        for claim in behavior["claims"]:
            category = claim["category"].capitalize()
            statement = " ".join(claim["statement"].split())
            key = category, statement
            if key in seen:
                continue
            seen.add(key)
            escaped = re.sub(r"[\\`*_\[\]<>~&]", r"\\\g<0>", statement)
            yield f"- **{category}** {escaped} ({link('Evidence', behavior['artifact'])})"


def render(artifact):
    inputs = artifact["inputs"]
    linked = sum(bool(item["roots"]) for item in inputs)
    coverage = artifact["root_coverage"]
    summary = artifact["local_review"]
    evidence = {row["id"]: row for row in artifact["evidence"]}
    roots = {root["component"]: root for root in coverage}
    details = link("Full evidence and signatures", "intent-usage.json")
    root_label = "root" if len(coverage) == 1 else "roots"
    lines = [
        "# Intent usage report", "",
        f"{len(coverage)} exported activity or alias {root_label}. "
        f"{linked} of {len(inputs)} input reads linked to incoming values.", "",
        details + ".", "",
    ]
    if not linked:
        lines.extend(["No linked input traces were found.", ""])
    for item in inputs:
        read = item["read"]
        getter = code(java_call(read["getter"], key=read["key"]))
        reader = read["method_id"]
        for root in item["roots"]:
            component = root["component"]
            implementation = roots[component]["implementation"].replace(".", "/")
            owner = f"L{implementation};"
            heading = component.rsplit(".", 1)[-1]
            if roots[component]["type"] == "activity-alias":
                heading += " (alias)"
            lines.extend([f"## {code(heading)} · {getter}", ""])
            for path in root["entry_paths"]:
                origin = path["origin"] or read["receiver_origin"]["kind"]
                label = {"launch_intent": "Launch", "redelivered_intent": "Redelivery"}.get(
                    origin, origin.replace("_", " ").capitalize()
                )
                methods = [path["entry_method"], *(call["target"] for call in path["calls"])]
                lines.append(f"- **{label}** {java_path(methods, owner)} → {getter}")
            uses = list(render_uses(root, reader, evidence))
            if uses:
                lines.extend(["", "**Calls using this input**", "", *uses])
            elif root["consumer_paths"]:
                lines.extend(["", "The input is used within the reader."])
            else:
                lines.extend(["", "No downstream use was identified."])
            lines.append("")
            explanations = list(render_behavior(root))
            if explanations:
                lines.extend(["**Local model observations**", "", *explanations, ""])
            if "review_chain" in root:
                lines.extend([link("Review evidence", root["review_chain"]), ""])

    lines.extend(["## Coverage and review", ""])
    if linked < len(inputs):
        lines.append(f"- {len(inputs) - linked} input reads have no linked trace.")
    for root in coverage:
        component = code(root["component"].rsplit(".", 1)[-1])
        sites = len(root["unresolved_edge_ids"])
        callbacks = len(root["unresolved_callbacks"])
        if sites or callbacks:
            lines.append(f"- {component} has {sites:,} unresolved calls and {callbacks:,} unresolved callbacks.")
    if summary["status"] == "not_run":
        lines.append("- Local review was not run.")
    else:
        index = link("Local review", summary["index"])
        pending = summary["pending_queries"]
        if pending:
            queries = "query" if pending == 1 else "queries"
            lines.append(f"- {index} has {pending} pending {queries}.")
        else:
            lines.append(f"- {index} completed.")
    skipped = summary.get("skipped_model_requests", [])
    if skipped:
        lines.extend(["", "## Model request errors", ""])
        for request in skipped:
            lines.append(f"- **Request {request['request']}**")
            by_error = defaultdict(list)
            for window in request["skipped_windows"]:
                label = f"{window['component']} · {window['read_id']} · window {window['window']}"
                by_error[window["diagnostic"]].append(link(code(label), window["artifact"]))
            for error, windows in by_error.items():
                lines.append(f"  - {code(error)}. Skipped {', '.join(windows)}.")
    return "\n".join(lines).rstrip() + "\n"


def run(folder, out, index_path=None, expected_hash=None):
    artifact = assemble(folder, out, index_path, expected_hash)
    markdown = render(artifact)
    out.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(dir=out, mode="w", encoding="utf-8", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(markdown)
        review.save(out / "intent-usage.json", artifact)
        temporary.replace(out / "report.md")
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
