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

Read `<output-folder>/report.md` for input paths, consumer calls, local model observations, and coverage gaps. `intent-usage.json` contains the linked evidence and full method signatures.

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

In a terminal, value flow lists exported activities after input discovery. Choose one or more numbers, or `a` for all. Scripts can select roots directly:

```sh
python3 -m intent_hunter app.apk --out runs/app \
  --activity com.example.MainActivity
```

Repeat `--activity` or provide comma-separated activity names. Selection happens after input discovery and before Stage 6 value flow.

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
| 8 · Report | Renders readable findings. | `intent-usage.json`, `report.md` |
