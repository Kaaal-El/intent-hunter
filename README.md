# Intent Hunter

```sh
python3 -m intent_hunter run path/to/app.apk --through report --out runs/app
```

Read the report at `runs/app/report.md`.

## Setup

| Requirement | Configuration |
| --- | --- |
| Python | 3.9 or newer. The tool uses the standard library only. |
| Install | `python3 -m venv .venv` then `. .venv/bin/activate` |
| Java | JDK 17 or newer through `JAVA_HOME`. |
| Android SDK | Command-Line Tools with `apkanalyzer`. Set `ANDROID_HOME` or `ANDROID_SDK_ROOT`, or keep `apkanalyzer` on `PATH`. |
| JADX | JADX distribution JAR. Set `JADX_JAR`, or pass `--jadx-jar /path/to/jadx-all.jar`. |

## Local AI

Stage 7 uses an OpenAI-compatible local chat server. Defaults:

```text
Server: http://127.0.0.1:1234
Model:  qwen/qwen3.5-9b
```

Start the server with that model, then run the normal command. Override either value when needed:

```sh
python3 -m intent_hunter run path/to/app.apk --through report --out runs/app \
  --model-server http://127.0.0.1:1234 \
  --model qwen/qwen3.5-9b
```

If the server is unavailable, analysis and report generation still run. Review status stays pending.

## Pipeline

`APK` → `Intake` → `Manifest` → `DEX` → `Graph` → `Inputs` → `Flow` → `Review` → `Report`

| Stage | Does | Writes |
| --- | --- | --- |
| 1 · Intake | Validates APK and inventories DEX files. | `apk-inventory.json` |
| 2 · Manifest | Decodes components and export rules. | `AndroidManifest.xml`, `component-inventory.json` |
| 3 · DEX | Indexes classes, methods, and calls. | `dex-index.json`, `activity-roots.json` |
| 4 · Graph | Resolves and traverses reachable calls. | `dispatch.json`, `call-graph.json` |
| 5 · Inputs | Finds Intent and Bundle reads. | `input-reads.json` |
| 6 · Flow | Traces values to downstream uses. | `value-flow.json` |
| 7 · Review | Adds optional local-model analysis. | `local-review/` |
| 8 · Report | Renders readable findings. | `intent-usage.json`, `report.md` |
