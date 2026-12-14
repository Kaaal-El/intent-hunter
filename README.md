# Intent Hunter

**Trace Android Intent inputs from exported activities to the code that uses them.**

Analyze a single APK locally without running it. Follow Intent extras, Bundles, and data URIs through DEX calls, then inspect the evidence in an HTML report.

## Installation

### 1. Install requirements

Run the prerequisites installer from the repository root on macOS or Linux. It sets up Python, pipx, a JDK, Android SDK Command-Line Tools, and JADX under your home directory. Local AI is optional. [Android SDK terms](https://developer.android.com/studio#command-line-tools-only)

```sh
./install.command
. "$HOME/.local/share/intent-hunter/toolchain.sh"
```

On macOS, you can double-click `install.command` in Finder and then source `toolchain.sh` in your terminal. Source it again in new terminals. The installer prints its path if you set `INTENT_HUNTER_INSTALL_DIR`.

### 2. Install Intent Hunter with pipx

Run these commands from the repository root.

```sh
pipx install .
```

### 3. Run your first scan

```sh
intent-hunter path/to/app.apk --out runs/app
```

Open `runs/app/report.html`. Run `intent-hunter` without arguments for guided setup.

<details>
<summary><strong>Manual requirements setup</strong></summary>

| Tool | Setup |
| --- | --- |
| Python 3.9+ and pipx | Install both and run `pipx ensurepath`. [pipx installation](https://github.com/pypa/pipx#install-pipx) |
| JDK 17+ | Set `JAVA_HOME` to the JDK directory or put `java` on `PATH`. [JDK downloads](https://adoptium.net/temurin/releases/) |
| Android SDK Command-Line Tools | Put `apkanalyzer` on `PATH` or set `ANDROID_HOME` to the SDK directory. [Android SDK downloads](https://developer.android.com/studio#command-line-tools-only) |
| JADX | Put `jadx` on `PATH` or set `JADX_JAR` to the distribution's `jadx-*-all.jar` file. [JADX releases](https://github.com/skylot/jadx/releases) |

</details>

## Analysis options

<details>
<summary><strong>Select activities or resume a run</strong></summary>

- Pass `--activity com.example.MainActivity` to trace one activity. Repeat the flag to trace several, or use `--activity all` for every eligible activity and alias.
- The terminal prompt selects all eligible roots after 10 seconds of inactivity.
- Run `intent-hunter --out runs/app` to resume from the first unfinished or invalid stage. Add `--activity all` to expand the saved selection.

</details>

<details>
<summary><strong>Use a local model</strong></summary>

Choose a model in the terminal or pass `--model MODEL_ID` in a script. Model review adds evidence-linked behavior observations to `report.html`. The OpenAI-compatible loopback server defaults to `http://127.0.0.1:1234` and can be changed with `--model-server`.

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
