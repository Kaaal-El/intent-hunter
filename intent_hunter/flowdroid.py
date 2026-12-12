"""Run the upstream FlowDroid CLI and report its APK data flows."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
from time import monotonic
from xml.etree import ElementTree

from . import dex, progress


INTENT = "Landroid/content/Intent;"
BUNDLES = {"Landroid/os/Bundle;", "Landroid/os/BaseBundle;"}
STRING_KEY = "(Ljava/lang/String;"
DEFAULT_SOURCE = "<android.content.Intent: java.lang.String getStringExtra(java.lang.String)>"
PRIMITIVES = dict(zip("VZBCSIJFD", "void boolean byte char short int long float double".split()))
SOOT_TYPE = r"[^\s,:;<>()[\]/]+(?:\[\])*"
SOOT_METHOD = re.compile(
    rf"<({SOOT_TYPE}): ({SOOT_TYPE}) (<init>|<clinit>|[^\s<>():]+)"
    rf"\(({SOOT_TYPE}(?:,{SOOT_TYPE})*)?\)>"
)
INVOKE = re.compile(r"\b(?:static|virtual|interface|special)invoke [^<]*(<.+?>)\(")
EMPTY_REASON = re.compile(r"^\[.*?\] ERROR \S+ - No (sources|sinks) found, aborting analysis$", re.M)
EMPTY_SUMMARY = re.compile(r"^\[.*?\] INFO soot\.jimple\.infoflow\.android\.SetupApplication - "
                           r"Found 0 leaks from 0 sources$", re.M)
CALLBACK_LIMIT = re.compile(r"^\[.*?\] WARN \S+ - Callback (?:calculation aborted due to timeout|"
                            r"analysis aborted early due to time or memory exhaustion)$", re.M)


class FlowDroidError(ValueError):
    pass


def sink_signature(value):
    if not SOOT_METHOD.fullmatch(value):
        raise argparse.ArgumentTypeError(
            "expected a Soot signature such as '<android.webkit.WebView: void loadUrl(java.lang.String)>'")
    return value


def positive_integer(value):
    try:
        count = int(value)
    except ValueError:
        count = 0
    if count < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return count


def add_command(commands):
    command = commands.add_parser("flowdroid", help="trace configured Intent reads with the upstream FlowDroid CLI")
    command.add_argument("apk", type=Path)
    command.add_argument("--out", required=True, type=Path, help="new FlowDroid output directory")
    command.add_argument("--flowdroid-jar", type=Path, help="upstream CLI JAR (or set FLOWDROID_JAR)")
    command.add_argument("--android-platforms", type=Path, help="SDK platforms directory or android.jar")
    command.add_argument("--jadx-jar", type=Path, help="JADX distribution JAR for DEX indexing")
    command.add_argument("--sink", required=True, action="append", type=sink_signature,
                         help="exact Soot call signature to track, repeatable")
    command.add_argument("--heap-mb", type=positive_integer, default=2048, help="FlowDroid JVM heap limit in MB")
    command.add_argument("--timeout", type=positive_integer, default=600, help="FlowDroid process limit in seconds")


def prerequisites(args):
    configured = args.flowdroid_jar or os.environ.get("FLOWDROID_JAR")
    if not configured or not Path(configured).is_file():
        raise FlowDroidError("Pass --flowdroid-jar or set FLOWDROID_JAR to the upstream CLI JAR")
    candidates = [args.android_platforms] if args.android_platforms else [
        Path(os.environ[key]) / "platforms" for key in ("ANDROID_HOME", "ANDROID_SDK_ROOT") if os.environ.get(key)
    ] + [Path.home() / "Library/Android/sdk/platforms", Path.home() / "Android/Sdk/platforms"]
    for path in candidates:
        if (path.is_file() and path.suffix == ".jar") or any(
                jar.is_file() for jar in path.glob("android-*/android.jar")):
            return Path(configured).resolve(), path.resolve()
    raise FlowDroidError("Pass --android-platforms with an Android SDK platforms directory or android.jar")


def java_type(descriptor):
    base = descriptor.lstrip("[")
    name = base[1:-1].replace("/", ".") if base.startswith("L") else PRIMITIVES[base]
    return name + "[]" * (len(descriptor) - len(base))


def soot_signature(method_id):
    owner, signature = method_id.split("->", 1)
    name, parameters = signature.split("(", 1)
    parameters, result = parameters.split(")", 1)
    arguments = ",".join(java_type(parameter) for parameter in re.findall(dex.TYPE, parameters))
    return f"<{java_type(owner)}: {java_type(result)} {name}({arguments})>"


def index_calls(index):
    methods = {}
    parents = {}
    for klass in sorted(index["classes"], key=lambda item: item["classpath_index"] or 0):
        if klass["classpath_index"] is None or klass["descriptor"] in parents:
            continue
        parents[klass["descriptor"]] = klass.get("superclass")
        for method in klass["methods"]:
            methods[soot_signature(method["id"])] = method
    return methods, parents


def source_definitions(methods, parents):
    owners = {INTENT: INTENT, **{bundle: bundle for bundle in BUNDLES}}

    def framework_owner(owner):
        ancestors = set()
        while owner not in owners and owner in parents and owner not in ancestors:
            ancestors.add(owner)
            owner = parents[owner]
        return owners.get(owner)

    sources = set()
    visited = set()
    for method in methods.values():
        for call in method["invokes"]:
            target = call.get("target_method")
            if not target or target in visited:
                continue
            visited.add(target)
            owner, signature = target.split("->", 1)
            framework = framework_owner(owner)
            name, args = signature.split("(", 1)
            if framework == INTENT:
                supported = signature in ("getData()Landroid/net/Uri;", "getDataString()Ljava/lang/String;",
                                          "getExtras()Landroid/os/Bundle;") or (
                    args.startswith(STRING_KEY[1:]) and
                    (name == "hasExtra" or (name.startswith("get") and name.endswith("Extra")))
                )
            else:
                supported = framework in BUNDLES and args.startswith(STRING_KEY[1:]) and (
                    name.startswith("get") or name == "containsKey")
            if supported and not signature.endswith(")V"):
                # Soot can resolve inherited Bundle methods to their BaseBundle declarations.
                candidates = BUNDLES if framework in BUNDLES else (framework,)
                sources.update(soot_signature(f"{candidate}->{signature}") for candidate in candidates)
                if owner != framework:
                    sources.add(soot_signature(target))
    return sorted(sources or {DEFAULT_SOURCE})


def describe_statement(element, methods):
    info = dict(element.attrib)
    method = methods.get(info.get("Method"))
    info["method_id"] = method["id"] if method else None
    invoke = INVOKE.search(info.get("Statement", ""))
    if invoke and method:
        target = invoke[1]
        sites = [site for site in method["invokes"]
                 if site.get("target_method") and soot_signature(site["target_method"]) == target]
        info["dex_invoke_candidates"] = sites
        if len(sites) == 1:
            info["dex_location"] = sites[0]
    return info


def read_results(xml, methods):
    try:
        root = ElementTree.parse(xml).getroot()
    except ElementTree.ParseError as error:
        raise FlowDroidError(f"Invalid FlowDroid result XML. See {xml}: {error}") from error
    state = root.get("TerminationState")
    if root.tag != "DataFlowResults" or not state:
        raise FlowDroidError(f"Unexpected FlowDroid result format. See {xml}")
    flows = []
    for result in root.findall("./Results/Result"):
        sink = result.find("Sink")
        sources = result.findall("Sources/Source")
        if sink is None or not sources:
            raise FlowDroidError(f"Incomplete source-to-sink result. See {xml}")
        sink_info = describe_statement(sink, methods)
        for source in sources:
            flows.append({
                "source": describe_statement(source, methods),
                "sink": sink_info,
                "path": [describe_statement(step, methods) for step in source.findall("TaintPath/PathElement")],
            })
    flows.sort(key=lambda flow: json.dumps(flow, sort_keys=True))
    return state, flows


def code_span(value):
    value = " ".join(value.splitlines())
    fence = "`" * (max((len(run) for run in re.findall(r"`+", value)), default=0) + 1)
    return f"{fence} {value} {fence}"


def describe(info):
    method = SOOT_METHOD.fullmatch(info.get("Method", ""))
    name = f"{method[1]}.{method[3]}({method[4] or ''})" if method else info.get("Method", "Unknown method")
    description = f"{code_span(name)} · {code_span(info.get('Statement', 'Unknown statement'))}"
    if location := info.get("dex_location"):
        description += f" · {code_span(location['dex_file'])} @ {location['instruction_offset']}"
    elif candidates := info.get("dex_invoke_candidates"):
        description += f" · {len(candidates)} candidate DEX offsets"
    if (line := info.get("LineNumber")) and line.isdigit() and int(line) > 0:
        description += f" · line {line}"
    return description


def render(record):
    lines = [
        "# FlowDroid Intent flows",
        "",
        f"APK {code_span(record['apk'])} · {len(record['flows'])} flows · "
        f"{record['elapsed_seconds']:.1f}s in FlowDroid",
        "",
        f"FlowDroid termination {code_span(record['termination_state'])}.",
        "",
        "Paths start at configured getter calls on any matching Intent or Bundle. "
        "Intent origin, exported component attribution, and runtime delivery remain unverified.",
        "",
        "[Definitions](sources-sinks.txt) · [Analysis log](flowdroid.log) · [Mapped results](flowdroid.json)",
    ]
    if record["raw_results"]:
        lines.append("[Raw FlowDroid XML](flowdroid.xml)")
    if record["callback_analysis_limited"]:
        lines.extend(["", "FlowDroid reported incomplete callback analysis."])
    for index, flow in enumerate(record["flows"], 1):
        lines.extend(["", f"## Flow {index}", "", f"- Source · {describe(flow['source'])}",
                      f"- Sink · {describe(flow['sink'])}", ""])
        if flow["path"]:
            lines.extend(f"{step}. {describe(info)}" for step, info in enumerate(flow["path"], 1))
        else:
            lines.append("FlowDroid returned this connection without a reconstructed path.")
    return "\n".join(lines) + "\n"


def analyze(args, apk, out, index_path, jar, platforms, java, original, file_state):
    index = json.loads(index_path.read_text(encoding="utf-8"))
    methods, parents = index_calls(index)
    sources = source_definitions(methods, parents)
    sinks = sorted(set(args.sink))
    if set(sources).intersection(sinks):
        raise FlowDroidError("Select sinks distinct from the configured getter sources")
    definitions, xml, log = (out / name for name in ("sources-sinks.txt", "flowdroid.xml", "flowdroid.log"))
    definitions.write_text(
        "".join(f"{signature} -> _{role}_\n"
                for role, signatures in (("SOURCE", sources), ("SINK", sinks)) for signature in signatures),
        encoding="utf-8",
    )
    command = [
        java, f"-Xmx{args.heap_mb}m", "-jar", str(jar), "-a", str(apk.resolve()), "-p", str(platforms),
        "-s", str(definitions.resolve()), "-o", str(xml.resolve()),
        "-pr", "PRECISE", "-pa", "CONTEXTSENSITIVE", "-ps", "-ol",
    ]
    progress.log(f"  FlowDroid configured {len(sources)} sources and {len(sinks)} sinks")
    start = monotonic()
    try:
        with log.open("wb") as stream, progress.waiting("FlowDroid"):
            process = subprocess.run(command, cwd=out.resolve(), stdout=stream, stderr=subprocess.STDOUT,
                                     timeout=args.timeout)
    except subprocess.TimeoutExpired as error:
        raise FlowDroidError(f"FlowDroid exceeded {args.timeout} seconds. See {log}") from error
    elapsed = monotonic() - start
    if file_state(apk.stat()) != original:
        raise FlowDroidError("APK changed during FlowDroid analysis")
    if process.returncode:
        raise FlowDroidError(f"FlowDroid exited with code {process.returncode}. See {log}")
    log_text = log.read_text(encoding="utf-8", errors="replace")
    raw = xml.is_file()
    if raw:
        state, flows = read_results(xml, methods)
    elif (reason := EMPTY_REASON.search(log_text)) and EMPTY_SUMMARY.search(log_text):
        state, flows = f"No {reason[1]} found", []
    else:
        raise FlowDroidError(f"FlowDroid produced no result XML. See {log}")
    callbacks_limited = bool(CALLBACK_LIMIT.search(log_text))
    record = {
        "schema_version": 1,
        "apk": apk.name,
        "apk_sha256": index["apk_sha256"],
        "command": command,
        "elapsed_seconds": round(elapsed, 3),
        "termination_state": state,
        "callback_analysis_limited": callbacks_limited,
        "raw_results": xml.name if raw else None,
        "sources": sources,
        "sinks": sinks,
        "flows": flows,
    }
    (out / "flowdroid.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    (out / "report.md").write_text(render(record), encoding="utf-8")
    if callbacks_limited or state not in {"Success", "No sources found", "No sinks found"}:
        raise FlowDroidError(f"FlowDroid returned partial results ({state}). See {out / 'report.md'}")
