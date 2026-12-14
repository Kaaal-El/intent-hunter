# Intent Hunter

From project root, install command into PATH with `pipx`:

```sh
pipx install .
```

Fresh reinstall after updates:

```sh
pipx uninstall intent-hunter >/dev/null 2>&1 || true
pipx install .
```

Use `pip` inside a virtual environment:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install --no-cache-dir --force-reinstall .
```

Activate `.venv` before each use:

```sh
. .venv/bin/activate
intent-hunter
```

Without arguments, Intent Hunter asks for the APK, output folder, model host if needed, and model.

Pass the APK and any pipeline options directly. The explicit `run` command also works. In an interactive terminal, Intent Hunter prompts for missing inputs and checks the model host when review is enabled.

```sh
intent-hunter path/to/app.apk --out runs/app
```

Open the printed `report.html` path for a call tree per incoming Intent read. The tree expands app calls that carry the tracked value and highlights input reads, WebView destinations, and unresolved evidence. `intent-usage.json` contains full evidence, coverage gaps, and local model observations.

## Resume a run

Run the same command with the same output directory. Intent Hunter resumes automatically when it finds a saved run.

```sh
intent-hunter path/to/app.apk --out runs/app
```

Resume verifies the APK and completed stage files, then starts at the first unfinished stage. It restores the saved analysis options and reuses completed model windows. A request interrupted before its result was saved is retried. If a stage file is missing or changed, resume rebuilds that stage and its dependents.

You can omit the APK path when the run saved it (`intent-hunter --out runs/app`). The `--resume` flag still works and requires an existing saved run. For older runs, supply the original APK and any custom settings the run did not save.

## Setup

| Requirement | Configuration |
| --- | --- |
| Python | 3.9 or newer. The tool uses the standard library only. |
| Install | `pipx install .`, or use the virtual-environment steps above. |
| Java | JDK 17 or newer through `JAVA_HOME`. |
| Android SDK | Command-Line Tools with `apkanalyzer`. Set `ANDROID_HOME` or `ANDROID_SDK_ROOT`, or keep `apkanalyzer` on `PATH`. |
| JADX | JADX distribution JAR. Set `JADX_JAR`, or pass `--jadx-jar /path/to/jadx-all.jar`. |

The guided run checks `http://127.0.0.1:1234/v1/models`, lists available models, and asks you to choose one. If that host fails, enter another local OpenAI-compatible host.

For scripts, use explicit arguments:

```sh
python3 -m intent_hunter path/to/app.apk --out runs/app \
  --model-server http://127.0.0.1:1234 \
  --model qwen/qwen3.5-9b
```

JVM analysis has no timeout by default for large APKs. Set `--jvm-timeout 3600` to cap it at one hour.

Local model inference also has no socket timeout by default. Set `--model-timeout 3600` for a one-hour socket timeout.

In a terminal, value flow lists manifest-eligible activities and aliases after input discovery. These must be exported and enabled, have no effective launch permission, and resolve to a concrete DEX implementation. `component-inventory.json` records manifest exclusion reasons and adds DEX exclusion reasons after root resolution. `activity-roots.json` records all root exclusions. Launch on a device still depends on the Android user, device state, and Intent.

Enter one or more numbers, or `a` for all. After 10 seconds without keyboard input, the prompt selects all eligible activities. Typing, deleting, and navigation keys restart the timer. Scripts can select roots directly:

```sh
python3 -m intent_hunter app.apk --out runs/app \
  --activity com.example.MainActivity
```

Repeat `--activity` or provide comma-separated activity names. Selection happens after input discovery and before Stage 6 value flow.

To expand a saved run to all eligible activities and aliases, use the same output directory:

```sh
intent-hunter --out runs/app --activity all
```

When the selection expands, resume reuses valid Stages 1–5 and rebuilds value flow, local review, and the report. Omitting `--activity` on resume keeps the saved selection.

Resuming a run created with the previous filter rebuilds activity roots and the affected downstream artifacts.

If the server is unavailable during a scripted run, analysis and report generation continue. Review status stays pending.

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
| 8 · Report | Renders readable findings. | `intent-usage.json`, `report.html` |
