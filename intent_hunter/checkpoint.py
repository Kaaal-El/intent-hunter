"""Track validated pipeline outputs and restore resumable run options."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re

from . import components, dex, report
from .intake import sha256


OUTPUTS = {
    "intake": ("apk-inventory.json",),
    "manifest": ("AndroidManifest.xml", "component-inventory.json"),
    "dex_index": ("dex-index.json", "activity-roots.json"),
    "call_graph": ("dispatch.json", "call-graph.json"),
    "input_discovery": ("input-reads.json",),
    "value_flow": ("value-flow.json",),
    "local_review": ("local-review/index.json",),
    "report": ("intent-usage.json", report.REPORT_FILENAME),
}
STAGES = tuple(OUTPUTS)
PATH_OPTIONS = {"apkanalyzer", "jadx_jar", "review_snippets"}
REVIEW_OPTIONS = (
    "model_server", "model", "no_model", "model_timeout", "prompt_bytes", "batch_size", "context_tokens",
    "min_free_memory_percent", "review_snippets",
)
OPTIONS = ("apkanalyzer", "jadx_jar", "jvm_timeout", "callback", "activity", *REVIEW_OPTIONS)
STATUSES = {"pending", "running", "passed", "failed", "blocked", "interrupted"}
ALL_ACTIVITIES = "all"
VALUE_FLOW_REVISION = 2
REPORT_REVISION = 1


@contextmanager
def locked(folder):
    # Keep the inode in place. The OS releases the lock even if the process is killed.
    with (folder / ".pipeline.lock").open("a+b") as stream:
        try:
            if os.name == "nt":
                import msvcrt

                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            raise ValueError(f"Another process is using this run directory: {folder}") from error
        yield


def read_json(path):
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def digest(path):
    with path.open("rb") as stream:
        return sha256(stream)


def load(folder):
    try:
        record = read_json(folder / "run.json")
        apk = record["apk"]
        current = record["stages"]
        if (record["schema_version"] != 1 or type(apk["name"]) is not str
                or (apk["sha256"] is not None and not re.fullmatch("[0-9a-f]{64}", apk["sha256"]))
                or set(current) != set(STAGES) or not set(current.values()) <= STATUSES
                or type(record["tools"]) is not dict or type(record["diagnostics"]) is not list
                or any(type(item) is not dict or item.get("stage") not in STAGES for item in record["diagnostics"])):
            raise ValueError("invalid run record")
        if "checkpoint" in record:
            saved = record["checkpoint"]
            if (saved["version"] != 1 or type(saved["apk_path"]) is not str
                    or type(saved["options"]) is not dict or type(saved["artifacts"]) is not dict):
                raise ValueError("invalid checkpoint")
        return record
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise ValueError(f"Cannot resume from {folder / 'run.json'}: {error}") from error


def activities(values):
    names = list(dict.fromkeys(part.strip() for value in values or () for part in value.split(",") if part.strip()))
    if ALL_ACTIVITIES in names and len(names) > 1:
        raise ValueError("Use --activity all by itself")
    return names


def options(args):
    result = {name: getattr(args, name) for name in OPTIONS}
    for name in PATH_OPTIONS:
        if result[name] is not None:
            result[name] = str(result[name].resolve())
    result["callback"] = list(dict.fromkeys(result["callback"] or dex.CALLBACKS))
    if result["activity"] is not None:
        result["activity"] = activities(result["activity"])
        if not result["activity"]:
            raise ValueError("At least one activity name is required")
    snippets = result["review_snippets"]
    result["snippets_sha256"] = digest(Path(snippets)) if snippets else None
    return result


def restore_options(folder, record, args):
    saved = record.get("checkpoint", {}).get("options")
    if saved is None:
        # Older pipelines stored their effective roots and review identity in stage artifacts.
        saved = {}
        for file, key, option in (
            ("activity-roots.json", "callbacks", "callback"),
            ("value-flow.json", "root_coverage", "activity"),
            ("local-review/index.json", "model", "model"),
            ("local-review/index.json", "server", "model_server"),
        ):
            try:
                artifact = read_json(folder / file)
                if artifact["apk_sha256"] != record["apk"]["sha256"]:
                    continue
                value = artifact[key]
                if option == "activity":
                    value = [row["component"] for row in value]
                if value:
                    saved[option] = value
            except (OSError, ValueError, KeyError, TypeError):
                continue
        if "model" not in saved and "local_model" in record["tools"]:
            saved["model"] = record["tools"]["local_model"]
    for name in OPTIONS:
        if name in saved and name not in getattr(args, "explicit_options", ()):
            value = saved[name]
            setattr(args, name, Path(value) if value is not None and name in PATH_OPTIONS else value)
    if args.no_model:
        args.model = None
    if args.activity and "activity" not in getattr(args, "explicit_options", ()):
        try:
            roots = read_json(folder / "activity-roots.json")
            if (roots["apk_sha256"] == record["apk"]["sha256"] and "excluded_activities" not in roots
                    and set(activities(args.activity)) == {row["component"] for row in roots["roots"]}):
                # Older runs saved an all-activities choice as a list of every root.
                args.activity = None
        except (OSError, ValueError, KeyError, TypeError):
            pass
    args.callback = tuple(dict.fromkeys(args.callback or dex.CALLBACKS))
    if args.activity is not None and not activities(args.activity):
        raise ValueError("At least one activity name is required")
    return saved


def output_names(folder, stage, apk_hash):
    yield from OUTPUTS[stage]
    if stage != "local_review":
        return
    index = read_json(folder / "local-review/index.json")
    if index["status"] != "passed" or index["apk_sha256"] != apk_hash:
        raise ValueError("Local review is incomplete or is for a different APK")
    chains = set()
    for window in index["windows"]:
        chain = window["chain_id"]
        if not re.fullmatch("[0-9a-f]{64}", chain):
            raise ValueError("Invalid review chain identifier")
        if chain not in chains:
            yield f"local-review/{chain}/chain.json"
            chains.add(chain)
        for result in window["results"].values():
            file = result["path"]
            if (result["status"] != "passed"
                    or not re.fullmatch(rf"{chain}/[1-9]\d*/(?:usage|behavior)-[0-9a-f]{{64}}\.json", file)):
                raise ValueError("Invalid saved review result")
            yield f"local-review/{file}"


def artifact_hashes(folder, stage, apk_hash, *, legacy=False):
    if stage == "dex_index" and "excluded_activities" not in read_json(folder / "activity-roots.json"):
        raise ValueError("Activity roots predate the activity eligibility rules")
    artifacts = {}
    for file in output_names(folder, stage, apk_hash):
        path = folder / file
        if legacy and file == "AndroidManifest.xml":
            components.parse_manifest(path.read_bytes())
        if legacy and file.endswith(".json"):
            data = read_json(path)
            if (type(data) is not dict
                    or ((file in OUTPUTS[stage] or "apk_sha256" in data) and data.get("apk_sha256") != apk_hash)
                    or file == "call-graph.json" and data.get("traversal_status") != "complete"):
                raise ValueError(f"Invalid legacy artifact: {file}")
        artifacts[file] = digest(path)
    return artifacts


def first_unfinished(folder, record, saved_options, requested_options, through="report"):
    old = record.get("checkpoint")
    overrides = {
        "manifest": ("apkanalyzer",),
        "dex_index": ("callback", "jadx_jar"),
        "local_review": ("model_server", "model", "prompt_bytes", "context_tokens",
                         "review_snippets", "snippets_sha256"),
    }
    preserved = {}
    for stage in STAGES[:STAGES.index(through) + 1]:
        if record["stages"][stage] != "passed":
            return stage, preserved
        if stage == "local_review" and saved_options.get("no_model", False) != requested_options["no_model"]:
            return stage, preserved
        if stage == "report" and (old is None or old.get("report_revision") != REPORT_REVISION):
            return stage, preserved
        if stage == "value_flow":
            if old is None or old.get("value_flow_revision") != VALUE_FLOW_REVISION:
                return stage, preserved
            requested = requested_options["activity"]
            if requested == [ALL_ACTIVITIES]:
                roots = read_json(folder / "activity-roots.json")["roots"]
                if ("activity" not in saved_options
                        or set(saved_options["activity"] or ()) != {root["component"] for root in roots}):
                    return stage, preserved
            elif "activity" in saved_options and saved_options["activity"] != requested:
                return stage, preserved
        if any(name in saved_options and saved_options[name] != requested_options[name]
               for name in overrides.get(stage, ())):
            return stage, preserved
        try:
            files = artifact_hashes(folder, stage, record["apk"]["sha256"], legacy=old is None)
        except (OSError, ValueError, KeyError, TypeError):
            return stage, preserved
        if old is not None and old["artifacts"].get(stage) != files:
            return stage, preserved
        preserved[stage] = files
    return None, preserved
