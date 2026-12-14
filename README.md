# Intent Hunter

**Trace Android Intent inputs from exported activities to the code that uses them.**

Analyze a single APK locally without running it. Follow Intent extras, Bundles, and data URIs through DEX calls, then inspect the evidence in an HTML report.

## Quick start

From the repository root, with the [requirements](#requirements) installed:

```sh
pipx install .
intent-hunter path/to/app.apk --out runs/app
```

Open `runs/app/report.html`. Run `intent-hunter` on its own for guided setup.

### Requirements

| Tool | Setup |
| --- | --- |
| Python 3.9+ | Install with `pipx`, or use `python -m pip install .` in an active virtual environment. |
| JDK 17+ | Put `java` on `PATH` or set `JAVA_HOME`. |
| Android SDK Command-Line Tools | Put `apkanalyzer` on `PATH` or set `ANDROID_HOME` or `ANDROID_SDK_ROOT`. |
| JADX distribution | Set `JADX_JAR` to the `jadx-*-all.jar` file or pass `--jadx-jar`. |
| Local LLM (optional) | For model-assisted review, serve a chat model through an OpenAI-compatible loopback API. |

## Analysis options

<details>
<summary><strong>Select activities or resume a run</strong></summary>

- Pass `--activity com.example.MainActivity` to trace one activity. Repeat the flag to trace several, or use `--activity all` for every eligible activity and alias.
- The terminal prompt selects all eligible roots after 10 seconds of inactivity.
- Run `intent-hunter --out runs/app` to resume from the first unfinished or invalid stage. Add `--activity all` to expand the saved selection.

</details>

<details>
<summary><strong>Use a local model</strong></summary>

Choose a model in the terminal or pass `--model MODEL_ID` in a script. Model review adds evidence-linked behavior summaries beside input traces in `report.html`. The OpenAI-compatible loopback server defaults to `http://127.0.0.1:1234` and can be changed with `--model-server`.

If discovery finds no models, enter another local server URL or press Enter for static review. You can also choose `0` from the model list to skip AI review.

A noninteractive run still writes both reports if model-dependent review is pending. It exits with status `1`.

</details>

<details>
<summary><strong>Generate a report without a model</strong></summary>

Pass `--no-model` to bypass model discovery and generate the report with static review:

```sh
intent-hunter path/to/app.apk --out runs/static --activity all --no-model
```

</details>

See `intent-hunter run --help` for pipeline options and `intent-hunter --help` for standalone stages.

## Reports

| Output | What to look for |
| --- | --- |
| `report.html` | Call trees with input reads, downstream uses, verified guards, and unresolved calls. |
| `intent-usage.json` | Full analysis evidence, coverage gaps, and available model annotations. |
| `component-inventory.json` | Manifest declarations, including activities, aliases, services, receivers, and providers. |

### Value flow and review evidence

Tracing starts from enabled, exported activities and aliases with no launch permission and a concrete DEX implementation. Evidence IDs connect roots, input reads, call sites, and tracked arguments. Reflection, dynamic loading, and unmodeled callbacks can limit coverage.
