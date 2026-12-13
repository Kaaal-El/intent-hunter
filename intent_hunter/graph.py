"""Traverse resolved DEX call sites from each exported activity root."""

from collections import deque
import json

from . import progress


class GraphError(ValueError):
    pass


def read_artifact(path):
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def reachable(methods, entries):
    pending = deque(entries)
    visited = dict.fromkeys(entries)
    edge_ids = []
    processed_methods = 0
    while pending:
        method_id = pending.popleft()
        processed_methods += 1
        progress.update("Traversing reachable methods", processed_methods)
        for edge in methods[method_id]["edges"]:
            edge_ids.append(edge["id"])
            for target in edge["targets"]:
                if target not in visited:
                    visited[target] = None
                    pending.append(target)
    return list(visited), edge_ids


def build(dispatch_path, roots_path, components_path):
    try:
        dispatch = read_artifact(dispatch_path)
        activity_roots = read_artifact(roots_path)
        components = read_artifact(components_path)
        apk_hash = dispatch["apk_sha256"]
        if not apk_hash or any(
            item["schema_version"] != 1 or item["apk_sha256"] != apk_hash
            for item in (dispatch, activity_roots, components)
        ):
            raise GraphError("Expected version 1 artifacts with matching APK SHA-256 values")
        if "excluded_activities" not in activity_roots:
            raise GraphError("Rebuild activity-roots.json with the current activity eligibility rules")
        methods = {method["id"]: method for method in dispatch["methods"]}
        if len(methods) != len(dispatch["methods"]):
            raise GraphError("Dispatch artifact contains duplicate method IDs")
        edges = {}
        for method in progress.track(methods.values(), "Checking dispatch methods"):
            for edge in method["edges"]:
                edge_id = edge["id"]
                if edge_id in edges or edge["caller"] != method["id"]:
                    raise GraphError(f"Invalid dispatch edge {edge_id}")
                if any(target not in methods for target in edge["targets"]):
                    raise GraphError(f"Unknown target in dispatch edge {edge_id}")
                edges[edge_id] = edge

        roots = []
        for root in progress.track(activity_roots["roots"], "Preparing activity roots"):
            entries = []
            for callback in root["callbacks"]:
                if callback["status"] != "resolved":
                    continue
                method_id = callback["method_id"]
                method = methods.get(method_id)
                if (method is None or not method["has_code"]
                        or any(callback[field] != method[field] for field in
                               ("signature", "dex_file", "dex_header_offset"))):
                    raise GraphError(f"Unknown or mismatched activity callback {method_id}")
                entries.append(method_id)
            roots.append({
                **root, "entry_method_ids": list(dict.fromkeys(entries)),
                "traversal_status": "pending", "reachable_method_ids": [], "edge_ids": [],
            })
        return {**traverse(apk_hash, components, roots, methods, edges),
                "excluded_activities": activity_roots["excluded_activities"]}
    except (KeyError, TypeError, json.JSONDecodeError, UnicodeError) as error:
        raise GraphError(f"Invalid call graph input: {error}") from error


def traverse(apk_hash, components, roots, methods, edges):
    status = "complete"
    for root in progress.track(roots, "Traversing activity roots"):
        try:
            method_ids, edge_ids = reachable(methods, root["entry_method_ids"])
            root.update(traversal_status="complete", reachable_method_ids=method_ids, edge_ids=edge_ids)
        except KeyboardInterrupt:
            status = "interrupted"
            root.update(traversal_status="interrupted", reachable_method_ids=[], edge_ids=[])
            break

    reachable_ids = dict.fromkeys(method for root in roots for method in root["reachable_method_ids"])
    reachable_edges = dict.fromkeys(edge for root in roots for edge in root["edge_ids"])
    return {
        "schema_version": 1,
        "apk_sha256": apk_hash,
        "traversal_status": status,
        "component_inventory": components,
        "roots": roots,
        "methods": [
            {key: value for key, value in methods[method].items() if key != "edges"}
            for method in reachable_ids
        ],
        "edges": [edges[edge] for edge in reachable_edges],
        "unresolved_edge_ids": [edge for edge in reachable_edges if edges[edge]["unresolved"]],
    }
