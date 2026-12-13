"""Command-line entry point for Intent Hunter."""

import argparse
import json
import os
from pathlib import Path
import platform
import stat
import sys

from . import __version__
from . import components, dex, graph, progress, report, review
from .intake import IntakeError, inventory, sha256


STAGES = (
    "intake", "manifest", "dex_index", "call_graph", "input_discovery",
    "value_flow", "local_review", "report",
)


def write_json(path, data):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def file_state(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def record_stage(run_path, record, stage, status):
    record["stages"][stage] = status
    write_json(run_path, record)
    progress.stage(stage, status)


def fail(run_path, record, stage, code, error):
    record["diagnostics"].append({"stage": stage, "code": code, "message": str(error)})
    for downstream in STAGES[STAGES.index(stage) + 1:]:
        record["stages"][downstream] = "blocked"
    record_stage(run_path, record, stage, "failed")
    print(f"{stage}: {error}", file=sys.stderr)
    return 1


def run(apk, out, args):
    out.mkdir(parents=True)
    run_path = out / "run.json"
    record = {
        "schema_version": 1,
        "apk": {"name": apk.name, "sha256": None},
        "tools": {"intent_hunter": __version__, "python": platform.python_version()},
        "stages": dict.fromkeys(STAGES, "pending"),
        "diagnostics": [],
    }
    record_stage(run_path, record, "intake", "running")
    try:
        if not stat.S_ISREG(apk.stat().st_mode):
            raise IntakeError("invalid_input", "APK path must refer to a regular file")
        with apk.open("rb") as stream:
            original = file_state(os.fstat(stream.fileno()))
            record["apk"]["sha256"] = sha256(stream, size=original[2])
            stream.seek(0)
            dex_files = inventory(stream)
            if original != file_state(os.fstat(stream.fileno())):
                raise IntakeError("input_changed", "APK changed during intake")
    except (IntakeError, OSError) as error:
        code = error.code if isinstance(error, IntakeError) else "input_io"
        return fail(run_path, record, "intake", code, error)

    apk_inventory = out / "apk-inventory.json"
    write_json(apk_inventory, {
        "schema_version": 1,
        "apk_sha256": record["apk"]["sha256"],
        "dex_files": dex_files,
    })
    record_stage(run_path, record, "intake", "passed")
    if args.command == "intake":
        return 0

    if args.command != "dex-index":
        status = manifest(apk, out, original, run_path, record, args)
        if status or args.command == "manifest" or args.through == "manifest":
            return status

    record_stage(run_path, record, "dex_index", "running")
    try:
        runtime = dex.runtime(args.jadx_jar)
        record["tools"].update(dex.versions(runtime, jvm_timeout(args)))
        if original != file_state(apk.stat()):
            raise dex.DexError("input_changed", "APK changed before DEX indexing")
        index_path = out / "dex-index.json"
        dex.write_artifact(runtime, "index", index_path, apk, apk_inventory, timeout=jvm_timeout(args))
        if original != file_state(apk.stat()):
            index_path.unlink()
            raise dex.DexError("input_changed", "APK changed during DEX indexing")
        if args.command == "run":
            dex.write_artifact(runtime, "roots", out / "activity-roots.json",
                               index_path, out / "component-inventory.json", callbacks=args.callback,
                               timeout=jvm_timeout(args))
    except (dex.DexError, OSError) as error:
        code = error.code if isinstance(error, dex.DexError) else "dex_index_io"
        return fail(run_path, record, "dex_index", code, error)
    record_stage(run_path, record, "dex_index", "passed")
    if args.command != "run" or args.through == "dex-index":
        return 0

    record_stage(run_path, record, "call_graph", "running")
    try:
        dispatch_path = out / "dispatch.json"
        dex.write_artifact(runtime, "dispatch", dispatch_path, index_path, timeout=jvm_timeout(args))
        artifact = graph.build(dispatch_path, out / "activity-roots.json", out / "component-inventory.json")
        write_json(out / "call-graph.json", artifact)
        if artifact["traversal_status"] == "interrupted":
            return fail(run_path, record, "call_graph", "traversal_interrupted", "Call graph traversal interrupted")
    except (dex.DexError, graph.GraphError, OSError) as error:
        code = error.code if isinstance(error, dex.DexError) else "call_graph_error"
        return fail(run_path, record, "call_graph", code, error)
    except KeyboardInterrupt:
        return fail(run_path, record, "call_graph", "call_graph_interrupted", "Call graph stage interrupted")
    record_stage(run_path, record, "call_graph", "passed")
    if args.through == "call-graph":
        return 0

    graph_path = out / "call-graph.json"
    input_reads = out / "input-reads.json"
    selected_activities = ()
    for stage, agent, path, inputs in (
        ("input_discovery", "inputs", input_reads, (graph_path,)),
        ("value_flow", "value-flow", out / "value-flow.json", (graph_path, input_reads)),
    ):
        if stage == "value_flow":
            try:
                selected_activities = select_activities(graph_path, args.activity)
            except ValueError as error:
                return fail(run_path, record, stage, "activity_selection", error)
        record_stage(run_path, record, stage, "running")
        try:
            selected = selected_activities if stage == "value_flow" else ()
            write_apk_artifact(runtime, agent, path, apk, original, apk_inventory, *inputs,
                               callbacks=selected, timeout=jvm_timeout(args))
        except (dex.DexError, OSError) as error:
            code = error.code if isinstance(error, dex.DexError) else f"{stage}_io"
            return fail(run_path, record, stage, code, error)
        except KeyboardInterrupt:
            return fail(run_path, record, stage, f"{stage}_interrupted", f"{stage} interrupted")
        record_stage(run_path, record, stage, "passed")
        if args.through == stage.replace("_", "-"):
            return 0
    record_stage(run_path, record, "local_review", "running")
    try:
        artifact = run_review(out, args, expected_hash=record["apk"]["sha256"])
    except (review.ReviewError, OSError) as error:
        return fail(run_path, record, "local_review", "local_review_error", error)
    except KeyboardInterrupt:
        return fail(run_path, record, "local_review", "local_review_interrupted", "Local review interrupted")
    record["tools"]["local_model"] = artifact["model"]
    if artifact["status"] == "pending":
        record["diagnostics"].append({"stage": "local_review", "code": "review_pending",
                                      "message": "See local-review/index.json for pending queries"})
    record_stage(run_path, record, "local_review", artifact["status"])
    if args.through == "report":
        record_stage(run_path, record, "report", "running")
        try:
            report.run(out, out, out / "local-review/index.json", record["apk"]["sha256"])
        except (report.ReportError, OSError) as error:
            return fail(run_path, record, "report", "report_error", error)
        except KeyboardInterrupt:
            return fail(run_path, record, "report", "report_interrupted", "Report assembly interrupted")
        record_stage(run_path, record, "report", "passed")
    return 0 if artifact["status"] == "passed" else 1


def run_review(folder, args, questions=tuple(review.QUESTIONS), expected_hash=None):
    client = review.LocalModel(args.model_server, args.model, args.model_timeout,
                               args.context_tokens, args.min_free_memory_percent)
    snippets = review.load_snippets(args.review_snippets) if args.review_snippets else None
    return review.run(folder, args.out, client, questions, args.prompt_bytes, expected_hash, snippets, args.batch_size)


def add_review_options(command):
    command.add_argument("--model-server", help="loopback model server URL")
    command.add_argument("--model", help="local chat model ID")
    command.add_argument("--model-timeout", type=float,
                         help="model socket timeout in seconds; omitted or 0 disables timeout")
    command.add_argument("--prompt-bytes", type=int, default=review.INPUT_BYTES,
                         help="maximum serialized prompt bytes per query")
    command.add_argument("--batch-size", type=int, default=review.BATCH_SIZE,
                         help=f"maximum windows per model request (1–{review.MAX_BATCH_SIZE})")
    command.add_argument("--context-tokens", type=int, default=review.CONTEXT_TOKENS,
                         help="model context budget including reserved output tokens")
    command.add_argument("--min-free-memory-percent", type=int, default=review.MIN_FREE_PERCENT,
                         help="pause model requests below this host memory headroom percentage")
    command.add_argument("--review-snippets", type=Path, help="JSON object of JADX snippets by evidence ID")


def add_jvm_options(command):
    command.add_argument("--jvm-timeout", type=int, default=0,
                         help="JVM timeout in seconds; 0 disables timeout")


def jvm_timeout(args):
    return args.jvm_timeout or None


def select_activities(call_graph, requested=()):
    names = tuple(root["component"] for root in
                  graph.read_artifact(call_graph)["roots"])
    if requested:
        requested = tuple(name.strip() for item in requested for name in item.split(",") if name.strip())
        unknown = [name for name in requested if name not in names]
        if unknown:
            raise ValueError(f"Unknown exported activity: {unknown[0]}")
        selected = tuple(dict.fromkeys(requested))
        if not selected:
            raise ValueError("At least one exported activity is required")
        return selected
    if not sys.stdin.isatty() or len(names) <= 1:
        return names
    progress.log("\n  Exported activities")
    for index, name in enumerate(names, 1):
        progress.log(f"    {index}) {name}")
    progress.log("    a) All activities")
    while True:
        choice = prompt("Select activity numbers, comma-separated, or a")
        if choice.lower() == "a":
            return names
        try:
            selected = tuple(names[int(item.strip()) - 1] for item in choice.split(","))
            if selected and len(set(selected)) == len(selected):
                return selected
        except (ValueError, IndexError):
            pass
        progress.log("  ! Choose activity numbers or a.")


def prompt(text):
    sys.stderr.write(f"\n{text}: ")
    sys.stderr.flush()
    while True:
        value = input().strip()
        if value:
            return value
        progress.log("  ! Required.")


def model_choices(server):
    while True:
        try:
            return server, review.model_ids(server)
        except review.ReviewError:
            server = prompt(f"LLM host URL ({server} unavailable)")


def choose_model(server):
    server, models = model_choices(server)
    progress.log("\n  Available local models")
    for index, model in enumerate(models, 1):
        progress.log(f"    {index}) {model}")
    while True:
        choice = prompt("Select model number")
        try:
            selected = models[int(choice) - 1]
            progress.log(f"  Selected model: {selected}")
            return server, selected
        except (ValueError, IndexError):
            progress.log(f"  ! Choose 1-{len(models)}.")


def ask_apk():
    apk = Path(prompt("Input APK"))
    while not apk.is_file():
        apk = Path(prompt("APK not found; input APK"))
    return apk


def interactive_run():
    apk = ask_apk()
    out = Path(prompt("Output folder"))
    server, model = choose_model(review.SERVER)
    return ["run", str(apk), "--out", str(out), "--through", "report",
            "--model-server", server, "--model", model]


def write_apk_artifact(runtime, agent, path, apk, original, inventory_path, *inputs,
                       callbacks=(), timeout=dex.JVM_TIMEOUT):
    if original != file_state(apk.stat()):
        raise dex.DexError("input_changed", f"APK changed before {agent}")
    dex.write_artifact(runtime, agent, path, apk, inventory_path, *inputs,
                       callbacks=callbacks, timeout=timeout)
    try:
        if original != file_state(apk.stat()):
            raise dex.DexError("input_changed", f"APK changed during {agent}")
    except (OSError, dex.DexError):
        path.unlink(missing_ok=True)
        raise


def verify_apk_inventory(apk, inventory_path):
    try:
        expected_hash = graph.read_artifact(inventory_path)["apk_sha256"]
    except (KeyError, TypeError, json.JSONDecodeError, UnicodeError) as error:
        raise dex.DexError("invalid_inventory", f"Invalid APK inventory: {error}") from error
    if not stat.S_ISREG(apk.stat().st_mode):
        raise dex.DexError("invalid_input", "APK path must refer to a regular file")
    with apk.open("rb") as stream:
        original = file_state(os.fstat(stream.fileno()))
        if sha256(stream, size=original[2]) != expected_hash:
            raise dex.DexError("apk_hash_mismatch", "APK and inventory must have matching APK SHA-256 values")
    return original


def manifest(apk, out, original, run_path, record, args):
    record_stage(run_path, record, "manifest", "running")
    try:
        executable = args.apkanalyzer or components.find_apkanalyzer()
        record["tools"]["apkanalyzer"] = components.tool_version(executable)
        if original != file_state(apk.stat()):
            raise components.ManifestError("input_changed", "APK changed after intake")
        xml = components.extract(apk, executable)
        if original != file_state(apk.stat()):
            raise components.ManifestError("input_changed", "APK changed during manifest extraction")
        root = components.parse_manifest(xml)
        decoded = out / "AndroidManifest.xml"
        temporary = decoded.with_suffix(".tmp")
        temporary.write_bytes(xml)
        temporary.replace(decoded)
        if args.command == "run":
            report = components.inventory(root)
            report["apk_sha256"] = record["apk"]["sha256"]
            write_json(out / "component-inventory.json", report)
    except (components.ManifestError, OSError) as error:
        code = error.code if isinstance(error, components.ManifestError) else "manifest_io"
        return fail(run_path, record, "manifest", code, error)
    record_stage(run_path, record, "manifest", "passed")
    return 0


def main():
    parser = argparse.ArgumentParser(
        prog="intent-hunter",
        description="Run the pipeline with intent-hunter APK --out DIR. "
                    "See intent-hunter run --help for pipeline options.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command")
    for name, help_text in (
        ("run", "run the pipeline (default command)"),
        ("intake", "run only the intake agent"),
        ("manifest", "validate the APK and decode its manifest"),
        ("dex-index", "validate the APK and index its DEX members"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("apk", type=Path, nargs="?" if name == "run" else None)
        command.add_argument("--out", type=Path, required=name != "run", help="new output directory")
        if name in ("run", "manifest"):
            command.add_argument("--apkanalyzer", type=Path, help="path to SDK apkanalyzer")
        if name in ("run", "dex-index"):
            command.add_argument("--jadx-jar", type=Path, help="path to the JADX distribution JAR")
            add_jvm_options(command)
        if name == "run":
            command.add_argument("--through",
                                 choices=("manifest", "dex-index", "call-graph", "input-discovery",
                                          "value-flow", "local-review", "report"),
                                 default="report")
            add_review_options(command)
            command.add_argument("--activity", action="append",
                                 help="exported activity to analyze; repeat or separate names with commas")
            command.add_argument("--callback", type=dex.callback, action="append",
                                 help="override default lifecycle callbacks, repeatable")
    command = commands.add_parser("components", help="inventory a decoded manifest")
    command.add_argument("xml", type=Path)
    command.add_argument("--out", type=Path, required=True, help="new output directory")
    command = commands.add_parser("activity-roots", help="resolve lifecycle callbacks from Stage 2 and 3 artifacts")
    command.add_argument("dex_index", type=Path)
    command.add_argument("component_inventory", type=Path)
    command.add_argument("--out", type=Path, required=True, help="new output directory")
    command.add_argument("--jadx-jar", type=Path, help="path to the JADX distribution JAR")
    add_jvm_options(command)
    command.add_argument("--callback", type=dex.callback, action="append",
                         help="override default lifecycle callbacks, repeatable")
    for name, help_text in (
        ("input-discovery", "discover reachable Intent and Bundle reads"),
        ("value-flow", "trace values from reachable Intent and Bundle reads"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("apk", type=Path)
        command.add_argument("apk_inventory", type=Path)
        command.add_argument("call_graph", type=Path)
        if name == "value-flow":
            command.add_argument("input_reads", type=Path)
        command.add_argument("--out", type=Path, required=True, help="new output directory")
        command.add_argument("--jadx-jar", type=Path, help="path to the JADX distribution JAR")
        add_jvm_options(command)
        if name == "value-flow":
            command.add_argument("--activity", action="append",
                                 help="exported activity to analyze; repeat or separate names with commas")
    command = commands.add_parser("dispatch", help="resolve call sites from a DEX index")
    command.add_argument("dex_index", type=Path)
    command.add_argument("--out", type=Path, required=True, help="new output directory")
    command.add_argument("--jadx-jar", type=Path, help="path to the JADX distribution JAR")
    add_jvm_options(command)
    command = commands.add_parser("call-graph", help="traverse resolved calls from activity roots")
    command.add_argument("dispatch", type=Path)
    command.add_argument("activity_roots", type=Path)
    command.add_argument("component_inventory", type=Path)
    command.add_argument("--out", type=Path, required=True, help="new output directory")
    for name, help_text in (
        ("local-review", "run both local review agents"),
        ("usage-review", "classify usage from static evidence"),
        ("behavior-review", "explain behavior with the local model"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("artifacts", type=Path, help="directory with Stage 4 through 6 artifacts")
        command.add_argument("--out", type=Path, required=True, help="output directory, reusable for retries")
        add_review_options(command)
    command = commands.add_parser("report", help="assemble a report from static analysis and optional review")
    command.add_argument("artifacts", type=Path, help="directory with Stage 4 through 6 artifacts")
    command.add_argument("--review-index", type=Path,
                         help="combined review index (default: artifacts/local-review/index.json if present)")
    command.add_argument("--out", type=Path, required=True, help="report output directory")
    raw = sys.argv[1:]
    guided = not raw
    if guided:
        with progress.console(sys.stderr):
            raw = interactive_run()
    elif raw[0] not in commands.choices and raw[0] not in ("-h", "--help", "--version"):
        raw = ["run", *raw]
    args = parser.parse_args(raw)
    if hasattr(args, "model_server"):
        args.model_server = args.model_server or review.SERVER
        args.model = args.model or review.MODEL
    if args.command == "run" and sys.stdin.isatty():
        args.apk = args.apk or ask_apk()
        args.out = args.out or Path(prompt("Output folder"))
    if (not guided and args.command == "run" and args.through in ("local-review", "report")
            and sys.stdin.isatty()):
        with progress.console(sys.stderr):
            args.model_server, _ = model_choices(args.model_server)
            if "--model" not in raw:
                args.model_server, args.model = choose_model(args.model_server)
    if args.command in ("run", "activity-roots"):
        args.callback = tuple(dict.fromkeys(args.callback or dex.CALLBACKS))
    with progress.console(sys.stderr):
        return execute(args)


def execute(args):
    pipeline = args.command in ("run", "intake", "manifest", "dex-index")
    try:
        if pipeline:
            return run(args.apk, args.out, args)
        progress.stage(args.command, "running")
        status = standalone(args)
        progress.stage(args.command, status)
        if status == "pending":
            index = "index.json" if args.command == "local-review" else f"{args.command.split('-')[0]}-index.json"
            print(f"See local-review/{index} for pending queries", file=sys.stderr)
        return {"passed": 0, "pending": 1, "interrupted": 130}[status]
    except (components.ManifestError, dex.DexError, graph.GraphError, review.ReviewError, report.ReportError,
            ValueError, OSError) as error:
        progress.stage(args.command, "failed")
        print(f"{args.command}: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        progress.stage(args.command, "interrupted")
        return 130


def standalone(args):
    if args.command == "report":
        index = args.review_index
        if index is None:
            candidate = args.artifacts / "local-review/index.json"
            if candidate.exists():
                index = candidate
        report.run(args.artifacts, args.out, index)
        return "passed"
    if args.command in ("local-review", "usage-review", "behavior-review"):
        questions = tuple(review.QUESTIONS) if args.command == "local-review" else (args.command.split("-")[0],)
        artifact = run_review(args.artifacts, args, questions)
        return artifact["status"]
    if args.command == "components":
        inventory = components.inventory(components.parse_manifest(args.xml.read_bytes()))
        args.out.mkdir(parents=True)
        write_json(args.out / "component-inventory.json", inventory)
        return "passed"
    if args.command == "activity-roots":
        runtime = dex.runtime(args.jadx_jar)
        args.out.mkdir(parents=True)
        dex.write_artifact(runtime, "roots", args.out / "activity-roots.json",
                           args.dex_index, args.component_inventory, callbacks=args.callback,
                           timeout=jvm_timeout(args))
        return "passed"
    if args.command == "dispatch":
        runtime = dex.runtime(args.jadx_jar)
        args.out.mkdir(parents=True)
        dex.write_artifact(runtime, "dispatch", args.out / "dispatch.json", args.dex_index,
                           timeout=jvm_timeout(args))
        return "passed"
    if args.command == "call-graph":
        artifact = graph.build(args.dispatch, args.activity_roots, args.component_inventory)
        args.out.mkdir(parents=True)
        write_json(args.out / "call-graph.json", artifact)
        return "interrupted" if artifact["traversal_status"] == "interrupted" else "passed"
    if args.command in ("input-discovery", "value-flow"):
        original = verify_apk_inventory(args.apk, args.apk_inventory)
        runtime = dex.runtime(args.jadx_jar)
        args.out.mkdir(parents=True)
        if args.command == "input-discovery":
            write_apk_artifact(runtime, "inputs", args.out / "input-reads.json",
                               args.apk, original, args.apk_inventory, args.call_graph,
                               timeout=jvm_timeout(args))
        else:
            activities = select_activities(args.call_graph, args.activity)
            write_apk_artifact(runtime, "value-flow", args.out / "value-flow.json",
                               args.apk, original, args.apk_inventory, args.call_graph, args.input_reads,
                               callbacks=activities,
                               timeout=jvm_timeout(args))
        return "passed"
    raise ValueError(f"Unknown standalone command {args.command}")


if __name__ == "__main__":
    sys.exit(main())
