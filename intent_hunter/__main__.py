"""Command-line entry point for Intent Hunter."""

import argparse
import json
import os
from pathlib import Path
import platform
from select import select
import stat
import sys

from . import __version__
from . import checkpoint, components, dex, graph, progress, report, review
from .intake import IntakeError, inventory, sha256


STAGES = checkpoint.STAGES
ACTIVITY_IDLE_SECONDS = 10


def write_json(path, data):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def file_state(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def record_stage(run_path, record, stage, status):
    if status == "passed" and "checkpoint" in record:
        record["checkpoint"]["artifacts"][stage] = checkpoint.artifact_hashes(
            run_path.parent, stage, record["apk"]["sha256"],
        )
        if stage == "value_flow":
            record["checkpoint"]["value_flow_revision"] = checkpoint.VALUE_FLOW_REVISION
        if stage == "report":
            record["checkpoint"]["report_revision"] = checkpoint.REPORT_REVISION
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


def apk_identity(apk, *, intake_record=None):
    if not stat.S_ISREG(apk.stat().st_mode):
        raise IntakeError("invalid_input", "APK path must refer to a regular file")
    with apk.open("rb") as stream:
        original = file_state(os.fstat(stream.fileno()))
        digest = sha256(stream, size=original[2])
        dex_files = None
        if intake_record is not None:
            if intake_record["sha256"] not in (None, digest):
                raise IntakeError("input_changed", "APK changed since the saved run")
            intake_record["sha256"] = digest
            stream.seek(0)
            dex_files = inventory(stream)
        if original != file_state(os.fstat(stream.fileno())):
            raise IntakeError("input_changed", "APK changed while verifying its identity")
    return original, digest, dex_files


def has_saved_run(out):
    return out is not None and (out / "run.json").is_file()


def run(apk, out, args):
    resume = args.command == "run" and (getattr(args, "resume", False) or has_saved_run(out))
    if not resume:
        out.mkdir(parents=True)
    with checkpoint.locked(out):
        run_path = out / "run.json"
        original = None
        if resume:
            record = checkpoint.load(out)
            saved_apk = record.get("checkpoint", {}).get("apk_path")
            if apk is None:
                if not saved_apk:
                    raise ValueError("Pass the original APK path when resuming this older run")
                apk = Path(saved_apk)
            try:
                original, digest, _ = apk_identity(apk)
            except IntakeError as error:
                raise ValueError(str(error)) from error
            expected = record["apk"]["sha256"]
            if expected is not None and digest != expected:
                raise ValueError("APK SHA-256 differs from the saved run")
            if expected is None and apk.name != record["apk"]["name"]:
                raise ValueError("Pass the original APK when resuming a run interrupted before intake")
            saved_options = checkpoint.restore_options(out, record, args)
            requested = checkpoint.options(args)
            start, preserved = checkpoint.first_unfinished(
                out, record, saved_options, requested, args.through.replace("-", "_"),
            )
            progress.header(apk, out, args.model, args.through, restored=len(preserved),
                            verified=expected is not None)
            if start is not None:
                invalid = STAGES[STAGES.index(start):]
                record["stages"].update(dict.fromkeys(invalid, "pending"))
                record["diagnostics"] = [item for item in record["diagnostics"] if item["stage"] not in invalid]
                record["checkpoint"] = {"version": 1, "apk_path": str(apk.resolve()),
                                        "options": requested, "artifacts": preserved}
                if "value_flow" in preserved:
                    record["checkpoint"]["value_flow_revision"] = checkpoint.VALUE_FLOW_REVISION
                write_json(run_path, record)
        else:
            record = {
                "schema_version": 1,
                "apk": {"name": apk.name, "sha256": None},
                "tools": {"intent_hunter": __version__, "python": platform.python_version()},
                "stages": dict.fromkeys(STAGES, "pending"),
                "diagnostics": [],
            }
            if args.command == "run":
                record["checkpoint"] = {"version": 1, "apk_path": str(apk.resolve()),
                                        "options": checkpoint.options(args), "artifacts": {}}
                try:
                    size = apk.stat().st_size
                except OSError:
                    size = None
                progress.header(apk, out, args.model, args.through, size=size)
        try:
            result = run_pipeline(apk, out, args, record, original)
            if args.command == "run":
                review_pending = any(item.get("code") == "review_pending" for item in record["diagnostics"])
                partial = result == 1 and review_pending and record["stages"]["report"] != "failed"
                progress.finish(result, partial=partial)
            return result
        except KeyboardInterrupt:
            for stage, status in record["stages"].items():
                if status == "running":
                    record["diagnostics"].append({"stage": stage, "code": f"{stage}_interrupted",
                                                  "message": "Interrupted during execution"})
                    record_stage(run_path, record, stage, "interrupted")
                    if "checkpoint" in record:
                        progress.paused(apk, args.through)
                    break
            progress.finish(130)
            return 130


def run_pipeline(apk, out, args, record, original):
    run_path = out / "run.json"
    apk_inventory = out / "apk-inventory.json"
    index_path = out / "dex-index.json"
    graph_path = out / "call-graph.json"
    input_reads = out / "input-reads.json"
    runtime = None

    if record["stages"]["intake"] != "passed":
        record_stage(run_path, record, "intake", "running")
        try:
            original, digest, dex_files = apk_identity(apk, intake_record=record["apk"])
        except (IntakeError, OSError) as error:
            code = error.code if isinstance(error, IntakeError) else "intake_io"
            return fail(run_path, record, "intake", code, error)
        write_json(apk_inventory, {"schema_version": 1, "apk_sha256": digest, "dex_files": dex_files})
        record_stage(run_path, record, "intake", "passed")
    if args.command == "intake":
        return 0

    if args.command != "dex-index":
        if record["stages"]["manifest"] != "passed":
            status = manifest(apk, out, original, run_path, record, args)
            if status:
                return status
        if args.command == "manifest" or args.through == "manifest":
            return 0

    if record["stages"]["dex_index"] != "passed":
        record_stage(run_path, record, "dex_index", "running")
        try:
            runtime = dex.runtime(args.jadx_jar)
            record["tools"].update(dex.versions(runtime, jvm_timeout(args)))
            write_apk_artifact(runtime, "index", index_path, apk, original, apk_inventory,
                               timeout=jvm_timeout(args))
            if args.command == "run":
                roots_path = out / "activity-roots.json"
                components_path = out / "component-inventory.json"
                dex.write_activity_roots(runtime, roots_path, index_path, components_path, callbacks=args.callback,
                                         timeout=jvm_timeout(args))
                component_inventory = graph.read_artifact(components_path)
                roots = graph.read_artifact(roots_path)
                exclusions = {row["component"]: row["reason"] for row in roots["excluded_activities"]}
                progress.details(progress.units(len(roots["roots"]),
                                                "activity root discovered", "activity roots discovered"))
                for row in component_inventory["components"]:
                    if row["type"] in components.ACTIVITY_TYPES:
                        reason = components.activity_exclusion(row, component_inventory["warnings"])
                        row["activity_exclusion"] = reason
                        row["activity_implementation_exclusion"] = None if reason else exclusions.get(row["name"])
                write_json(components_path, component_inventory)
                record["checkpoint"]["artifacts"]["manifest"] = checkpoint.artifact_hashes(
                    out, "manifest", record["apk"]["sha256"],
                )
        except (dex.DexError, OSError) as error:
            code = error.code if isinstance(error, dex.DexError) else "dex_index_io"
            return fail(run_path, record, "dex_index", code, error)
        record_stage(run_path, record, "dex_index", "passed")
    if args.command != "run" or args.through == "dex-index":
        return 0

    if record["stages"]["call_graph"] != "passed":
        record_stage(run_path, record, "call_graph", "running")
        try:
            runtime = runtime or dex.runtime(args.jadx_jar)
            dispatch_path = out / "dispatch.json"
            dex.write_artifact(runtime, "dispatch", dispatch_path, index_path, timeout=jvm_timeout(args))
            artifact = graph.build(dispatch_path, out / "activity-roots.json", out / "component-inventory.json")
            write_json(graph_path, artifact)
            if artifact["traversal_status"] == "interrupted":
                raise KeyboardInterrupt
        except (dex.DexError, graph.GraphError, OSError) as error:
            code = error.code if isinstance(error, dex.DexError) else "call_graph_error"
            return fail(run_path, record, "call_graph", code, error)
        record_stage(run_path, record, "call_graph", "passed")
    if args.through == "call-graph":
        return 0

    for stage, agent, path, inputs in (
        ("input_discovery", "inputs", input_reads, (graph_path,)),
        ("value_flow", "value-flow", out / "value-flow.json", (graph_path, input_reads)),
    ):
        if record["stages"][stage] != "passed":
            selected = ()
            if stage == "value_flow":
                try:
                    selected = select_activities(graph_path, args.activity)
                except ValueError as error:
                    return fail(run_path, record, stage, "activity_selection", error)
                record["checkpoint"]["options"]["activity"] = list(selected) or None
            record_stage(run_path, record, stage, "running")
            if stage == "value_flow":
                progress.details(progress.units(len(selected), "root selected", "roots selected"))
            try:
                runtime = runtime or dex.runtime(args.jadx_jar)
                write_apk_artifact(runtime, agent, path, apk, original, apk_inventory, *inputs,
                                   callbacks=selected, timeout=jvm_timeout(args))
            except (dex.DexError, OSError) as error:
                code = error.code if isinstance(error, dex.DexError) else f"{stage}_io"
                return fail(run_path, record, stage, code, error)
            record_stage(run_path, record, stage, "passed")
        if args.through == stage.replace("_", "-"):
            return 0

    if record["stages"]["local_review"] != "passed":
        record_stage(run_path, record, "local_review", "running")
        try:
            artifact = run_review(out, args, expected_hash=record["apk"]["sha256"])
        except (review.ReviewError, OSError) as error:
            return fail(run_path, record, "local_review", "local_review_error", error)
        if artifact["model"] is None:
            record["tools"].pop("local_model", None)
        else:
            record["tools"]["local_model"] = artifact["model"]
        if artifact["status"] == "pending":
            record["diagnostics"].append({"stage": "local_review", "code": "review_pending",
                                          "message": "See local-review/index.json for pending queries"})
        record_stage(run_path, record, "local_review", artifact["status"])
    if args.through == "report":
        result_path = out / report.REPORT_FILENAME
        if record["stages"]["report"] != "passed":
            record_stage(run_path, record, "report", "running")
            try:
                result_path = report.run(out, out, out / "local-review/index.json", record["apk"]["sha256"])
            except (report.ReportError, OSError) as error:
                return fail(run_path, record, "report", "report_error", error)
            record_stage(run_path, record, "report", "passed")
        print(f"Report: {result_path.resolve()}")
    return 0 if record["stages"]["local_review"] == "passed" else 1


def run_review(folder, args, questions=tuple(review.QUESTIONS), expected_hash=None):
    client = review.LocalModel(args.model_server, args.model, args.model_timeout,
                               args.context_tokens, args.min_free_memory_percent)
    snippets = review.load_snippets(args.review_snippets) if args.review_snippets else None
    return review.run(folder, args.out, client, questions, args.prompt_bytes, expected_hash, snippets,
                      args.batch_size, static_only=getattr(args, "no_model", False))


def add_review_options(command):
    command.add_argument("--model-server", help="loopback model server URL")
    command.add_argument("--model", help="local chat model ID to use for model-assisted review")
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
    artifact = graph.read_artifact(call_graph)
    if "excluded_activities" not in artifact:
        raise ValueError("Rebuild call-graph.json with the current activity eligibility rules")
    names = tuple(root["component"] for root in artifact["roots"])
    if requested:
        selected = checkpoint.activities(requested)
        if selected == [checkpoint.ALL_ACTIVITIES]:
            return names
        exclusions = {row["component"]: row["reason"] for row in artifact["excluded_activities"]}
        for name in selected:
            if name in exclusions:
                raise ValueError(f"Activity {name} is ineligible because {exclusions[name]}")
            if name not in names:
                raise ValueError(f"Unknown activity: {name}")
        if not selected:
            raise ValueError("At least one activity name is required")
        return tuple(selected)
    if not names or not sys.stdin.isatty():
        return names
    with progress.suspend():
        return prompt_activities(names)


def prompt_activities(names):
    progress.log("\n  Manifest-eligible activities")
    for index, name in enumerate(names, 1):
        progress.log(f"    {index}) {name}")
    progress.log("    a) All activities")
    while True:
        choice = activity_choice()
        if choice is None:
            progress.log(f"  No keyboard input for {ACTIVITY_IDLE_SECONDS} seconds. Selecting all activities.")
            return names
        if choice.lower() == "a":
            return names
        try:
            numbers = [int(item) for item in choice.split(",")]
            if len(set(numbers)) == len(numbers) and all(1 <= number <= len(names) for number in numbers):
                return tuple(names[number - 1] for number in numbers)
        except ValueError:
            pass
        progress.log("  ! Choose activity numbers or a.")


def activity_choice():
    import termios

    fd = sys.stdin.fileno()
    original = termios.tcgetattr(fd)
    settings = original[:]
    settings[0] &= ~termios.IXON
    settings[3] &= ~(termios.ICANON | termios.ECHO | termios.IEXTEN)
    settings[6] = original[6][:]
    settings[6][termios.VMIN] = 1
    settings[6][termios.VTIME] = 0
    choice = ""
    escape = b""
    echo = sys.stderr.isatty()
    prompt_text = ("Select activity numbers, comma-separated, or a "
                   f"(all after {ACTIVITY_IDLE_SECONDS} seconds idle): ")
    try:
        termios.tcsetattr(fd, termios.TCSANOW, settings)
        sys.stderr.write(f"\n{prompt_text}")
        sys.stderr.flush()
        # Noncanonical input makes edits and navigation visible before Enter.
        while select([fd], [], [], ACTIVITY_IDLE_SECONDS)[0]:
            key = os.read(fd, 1)
            if not key or (key == b"\x04" and not choice):
                raise EOFError
            if key in (b"\n", b"\r"):
                return choice.strip()
            # Consume terminal escape sequences without adding them to the selection.
            if key == b"\x1b":
                escape = key
                continue
            if escape == b"\x1b" and key in (b"[", b"O"):
                escape += key
                continue
            if escape in (b"\x1b[", b"\x1bO"):
                if b"@" <= key <= b"~":
                    escape = b""
                continue
            escape = b""
            if key in (b"\x08", b"\x7f", original[6][termios.VERASE]):
                choice = choice[:-1]
            elif key == b"\x15":
                choice = ""
            elif key >= b" ":
                choice += key.decode("ascii", errors="replace")
            else:
                continue
            if echo:
                sys.stderr.write(f"\r\x1b[K{prompt_text}{choice}")
                sys.stderr.flush()
        return None
    finally:
        termios.tcsetattr(fd, termios.TCSANOW, original)
        sys.stderr.write("\n")
        sys.stderr.flush()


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
            progress.log(f"\n  No models available at {server}.")
            sys.stderr.write("  Local server URL (Enter to skip AI review): ")
            sys.stderr.flush()
            server = input().strip()
            if not server:
                return None, ()


def choose_model(server):
    server, models = model_choices(server)
    if not models:
        return None, None
    progress.log("\n  Available local models")
    for index, model in enumerate(models, 1):
        progress.log(f"    {index}) {model}")
    progress.log("    0) Skip AI review")
    while True:
        choice = prompt("Select model number")
        try:
            index = int(choice)
            if index == 0:
                return None, None
            if not 1 <= index <= len(models):
                raise ValueError
            selected = models[index - 1]
            progress.log(f"  Selected model: {selected}")
            return server, selected
        except ValueError:
            progress.log(f"  ! Choose 0-{len(models)}.")


def ask_apk():
    apk = Path(prompt("Input APK"))
    while not apk.is_file():
        apk = Path(prompt("APK not found; input APK"))
    return apk


def interactive_run():
    apk = ask_apk()
    out = Path(prompt("Output folder"))
    if has_saved_run(out):
        return ["run", str(apk), "--out", str(out)]
    server, model = choose_model(review.SERVER)
    command = ["run", str(apk), "--out", str(out)]
    if model is None:
        return [*command, "--no-model"]
    return [*command, "--model-server", server, "--model", model]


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
    add_progress_options(parser)
    parser.set_defaults(plain=False, verbose=False, quiet=False)
    commands = parser.add_subparsers(dest="command")
    for name, help_text in (
        ("run", "run the pipeline (default command)"),
        ("intake", "run only the intake agent"),
        ("manifest", "validate the APK and decode its manifest"),
        ("dex-index", "validate the APK and index its DEX members"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("apk", type=Path, nargs="?" if name == "run" else None)
        command.add_argument("--out", type=Path, required=name != "run",
                             help="output directory, reusable for resume" if name == "run" else "new output directory")
        if name in ("run", "manifest"):
            command.add_argument("--apkanalyzer", type=Path, help="path to SDK apkanalyzer")
        if name in ("run", "dex-index"):
            command.add_argument("--jadx-jar", type=Path, help="path to the JADX distribution JAR")
            add_jvm_options(command)
        if name == "run":
            command.add_argument("--resume", action="store_true", help="continue the existing run in --out")
            command.add_argument("--through",
                                 choices=("manifest", "dex-index", "call-graph", "input-discovery",
                                          "value-flow", "local-review", "report"),
                                 default="report")
            add_review_options(command)
            command.add_argument("--no-model", action="store_true",
                                 help="skip model discovery and use static review only")
            command.add_argument("--activity", action="append",
                                 help="eligible activity names (repeat or comma-separate), or all")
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
                                 help="eligible activity names (repeat or comma-separate), or all")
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
    for command in commands.choices.values():
        add_progress_options(command)
    raw = sys.argv[1:]
    leading = []
    while raw and raw[0] in ("--plain", "--verbose", "--quiet"):
        leading.append(raw[0])
        raw = raw[1:]
    guided = not raw
    if guided:
        if "--verbose" in leading and "--quiet" in leading:
            parser.error("--verbose and --quiet are mutually exclusive")
        with progress.console(sys.stderr, plain="--plain" in leading, verbose="--verbose" in leading,
                              quiet="--quiet" in leading):
            raw = interactive_run()
    elif raw[0] not in commands.choices and raw[0] not in ("-h", "--help", "--version"):
        raw = ["run", *raw]
    args = parser.parse_args([*leading, *raw])
    if args.verbose and args.quiet:
        parser.error("--verbose and --quiet are mutually exclusive")
    if args.command == "run":
        if args.no_model and args.model is not None:
            parser.error("--no-model and --model are mutually exclusive")
        if sys.stdin.isatty() and args.out is None:
            if not args.resume:
                args.apk = args.apk or ask_apk()
            args.out = Path(prompt("Output folder"))
        args.resume = args.resume or has_saved_run(args.out)
        if sys.stdin.isatty() and not args.resume:
            args.apk = args.apk or ask_apk()
        if args.out is None or (args.apk is None and not args.resume):
            parser.error("run requires --out and an APK path or a saved run")
    if args.command == "run" and args.resume:
        args.explicit_options = set()
        for token in raw:
            if token == "--":
                break
            if token.startswith("--"):
                flag = token[2:].split("=", 1)[0].replace("-", "_")
                matches = [name for name in checkpoint.OPTIONS if name.startswith(flag)]
                args.explicit_options.add(matches[0] if len(matches) == 1 else flag)
        if "model" in args.explicit_options:
            args.explicit_options.add("no_model")
    if hasattr(args, "model_server"):
        args.model_server = args.model_server or review.SERVER
    if (not guided and args.command == "run" and args.through in ("local-review", "report")
            and not args.resume and not args.no_model and sys.stdin.isatty()):
        with progress.console(sys.stderr, plain=args.plain, verbose=args.verbose, quiet=args.quiet):
            if args.model is None:
                server, args.model = choose_model(args.model_server)
            else:
                server, _ = model_choices(args.model_server)
            if server is None:
                args.no_model = True
                args.model = None
            else:
                args.model_server = server
    if args.command == "activity-roots" or (args.command == "run" and not args.resume):
        args.callback = tuple(dict.fromkeys(args.callback or dex.CALLBACKS))
    with progress.console(sys.stderr, plain=args.plain, verbose=args.verbose, quiet=args.quiet):
        return execute(args)


def add_progress_options(parser):
    parser.add_argument("--plain", action="store_true", default=argparse.SUPPRESS,
                        help="use line-based progress without terminal styling")
    parser.add_argument("--verbose", action="store_true", default=argparse.SUPPRESS,
                        help="include internal operation counts on stderr")
    parser.add_argument("--quiet", action="store_true", default=argparse.SUPPRESS,
                        help="show only prompts, issues, and the final status on stderr")


def execute(args):
    pipeline = args.command in ("run", "intake", "manifest", "dex-index")
    try:
        if pipeline:
            return run(args.apk, args.out, args)
        progress.stage(args.command, "running")
        if args.command in {"report", "local-review", "usage-review", "behavior-review"}:
            args.out.mkdir(parents=True, exist_ok=True)
            with checkpoint.locked(args.out):
                status = standalone(args)
        else:
            status = standalone(args)
        progress.stage(args.command, status)
        if args.command == "report" and status == "passed":
            print(f"Report: {(args.out / report.REPORT_FILENAME).resolve()}")
        if status == "pending":
            index = "index.json" if args.command == "local-review" else f"{args.command.split('-')[0]}-index.json"
            print(f"See local-review/{index} for pending queries", file=sys.stderr)
        return {"passed": 0, "pending": 1, "interrupted": 130}[status]
    except (components.ManifestError, dex.DexError, graph.GraphError, review.ReviewError, report.ReportError,
            ValueError, OSError) as error:
        progress.stage(args.command, "failed")
        print(f"{args.command}: {error}", file=sys.stderr)
        progress.finish(1)
        return 1
    except KeyboardInterrupt:
        progress.stage(args.command, "interrupted")
        progress.finish(130)
        return 130
    except Exception:
        progress.stage(args.command, "failed")
        progress.finish(1)
        raise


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
        dex.write_activity_roots(runtime, args.out / "activity-roots.json", args.dex_index,
                                 args.component_inventory, callbacks=args.callback, timeout=jvm_timeout(args))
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
