# Intent Hunter implementation plan

## Current status

Stages 1 through 8 and the guided one-command CLI are complete. Stage 8 fixture verification passed with the configured live model and with the model unavailable.

- [x] **Separate prerequisites from the pipx install.** `install.command` prepares the toolchain and writes the shell environment. The README runs `pipx install .` as the application install. Two installer runs in a fresh directory with spaces left no Intent Hunter package or launcher. After sourcing the shell environment, the isolated pipx install completed all eight fixture stages with zero model requests. Local test archives and a pipx installation test double verified the missing-tool branches. Live downloads remain open below.

- [x] **Put the requirements and pipx installation first in the README.** Documented Homebrew and manual dependency setup, `pipx install .`, and the first static scan. Kept the one-command installer as an optional path. An isolated pipx install used cached packages and existing macOS tools. Its launcher completed all eight APK fixture stages and generated HTML with zero model requests.

- [x] **Add a one-command installer for static analysis.** Repeated an Apple Silicon macOS install into a directory containing spaces with cached Python packages. The installed launcher completed all eight stages on the Stage 6 APK and wrote the HTML report with zero model requests. Local test archives exercised the missing-tool download, checksum, and extraction paths and produced a second working launcher. Shell syntax and help checks passed.
- [ ] **Verify the installer with live downloads on clean hosts.** The sandbox blocked access to PyPI and the upstream downloads. Native Linux and Intel macOS execution remain unverified.

- [x] **Add a concise input-to-sink summary.** Each HTML trace ends with a short description drawn from the call and value-flow evidence. AI observations are collapsed by default. Replayed 35 saved traces with byte-identical evidence JSON and repeat HTML. Focused checks covered a WebView URL sink alongside a separate logging branch, an unresolved route, a missing sink, escaping, and review links. Four fixture checks passed with a model test double, including report regeneration from a revision 1 checkpoint without repeating review. The sandbox left ignored scratch directories.

- [x] **Make local model selection optional.** Terminal-input checks covered no models, a replacement loopback URL, Enter to skip, `0` at the model menu, and `--no-model` without discovery. The APK fixture replay completed static review with zero model requests, preserved Stages 1–6, and resumed in both directions between static and model review.
- [x] **Show AI behavior summaries in HTML.** The fixture replay verified accepted claims and unknowns, escaped model text, and working evidence links. Rendering checks covered duplicate observations and partial review. A pre-change checkpoint regenerated the HTML from saved review results without repeating Stage 7. Model responses used a test double.

- [x] **List a local LLM in the README requirements.** Verified the optional model review entry against the loopback server validation and chat completions endpoint. The documented static-only workflow remains available.

- [x] **Improve the GitHub README layout.** Put the quick start first, used tables for requirements and reports, and grouped optional workflows in expandable sections. Verified the rendered Markdown tables and sections locally, resolved the heading links, checked shell syntax, and parsed the CLI examples against the current command.

- [x] **Remove the bundled model selection.** Removed the model identifier from source, docs, build copies, and saved artifacts. Fixture checks passed for guided choices, standalone review, reports without server requests when no model is selected, explicit requests through a model test double, and resume with unchanged static artifacts. Reinstalled the local command from a verified wheel and confirmed that its source and CLI help match the checkout.

- [x] **Condense the README.** Documented scope, setup, first run, activity selection, resume, reports, and model-assisted and static-only workflows. Verified pipeline options against installed CLI help, checked the examples against the checkout's argument parser, and checked the README anchor and whitespace. No APK analysis was rerun for this documentation change.

- [x] **Fix activity receiver dispatch in value flow.** The SDK fixture reproduced both sibling false positives with the previous analyzer. The fix retained the correct override for both activities and the alias, including through a static helper. Other read-to-root links and both unknown-receiver handler targets were preserved. The original Stage 6 fixture and saved `app-debug.apk` outputs matched byte for byte. A stale checkpoint reused Stages 1–5 and rebuilt Stage 6. A repeat resume reused Stages 1–6. A focused check used the supplied APK's DEX hierarchy and saved dispatch edge at `classes11.dex@38`. The known receiver narrowed 251 candidates to `VerifypinActivity.getFragment()`, and the unknown receiver retained all 251.
- [x] **Refresh the supplied `VerifypinActivity` report.** The full APK replay reused Stages 1–5 and passed Stages 6–8. The published `test/report.html` links zero reads across the selected root, and its review index has zero windows. Both false OTP paths are absent.
- [x] **Verify receiver dispatch across activity paths.** The SDK fixture checked nine read keys across four activity and alias roots. Stage 6 and the HTML report evidence agreed for class overrides, inherited interface defaults, virtual and interface range calls, superclass calls, a receiver passed through a helper return, a sibling override of a framework method, and an incompatible cast. Ambiguous non-activity receivers retained both consumer targets. The prior receiver fix failed the expanded fixture. Revision 1 checkpoints resumed at Stage 6, and a repeat resume reused it. The separate saved `app-debug.apk` output matched byte for byte. A focused check of the supplied APK still narrowed 251 candidates at `classes11.dex@38` to its single activity override. The expanded fixture's report passed with model review pending. The supplied large APK's full report was last rebuilt with revision 1.

- [x] **Investigate the `VerifypinActivity.onCreate` call shown in `test/report.html`.** Matched the original APK SHA-256 to the checkpoint and decoded both reported call sites directly from DEX. `classes5.dex@0` invokes `BaseCompactActivity.onCreate(Bundle)` with `invoke-super`. At `classes11.dex@38`, the base method calls `getFragment()` on the same activity instance. The saved dispatch includes two unrelated `VerifyotpfmaActivity` implementations alongside the `VerifypinActivity` override, and the value-flow evidence attributes both OTP reads to the selected root. The superclass call is valid. Both saved OTP paths have a false-positive dispatch edge. This was a static diagnosis. The Java view was unavailable, and the implementation and saved report were unchanged.

## Goal and scope

Analyze one APK locally without executing it. Trace exported activities and aliases through the app's call graph, identify Intent and Bundle readers and consumers, and explain their behavior with a local model. Inventory services, receivers, and providers for later tracing.

The first release includes Intent extras, Bundles, and Intent data URIs.

A local CLI runs one agent per task in dependency order. Each agent is individually runnable with declared inputs and outputs. Android and JVM tools produce evidence. Stage 7 uses static usage classification and reserves the local model for behavior that needs interpretation.

## Review and approval

- [x] Approve one APK per run and tracing from exported activities and aliases.
- [x] Include Intent data URIs alongside extras and Bundles in the first release.
- [x] Use `http://127.0.0.1:1234` as the local model server and let users choose their model.
- [x] Approve the implementation checklist and acceptance checks below.

## Implementation stages

### CLI progress and stage logs

- [x] **Show progress within each value-flow root.** The JVM reports the current root and a fixed count of callback analyses, including lifecycle replays. Verified every callback count across four fixture roots and a run selecting only the alias. Rich rendered the initial, intermediate, and complete percentages. The standalone CLI displayed callback progress, and the four-root evidence matched the saved baseline byte for byte. Java 17 target compilation passed.
- [x] **Install the activity selection fix locally.** Built an offline wheel from the checkout and installed it into the existing pipx environment. Both installed commands show the `all` option in help.
- [x] **Expand a saved activity selection.** An Android SDK fixture resumed from one root to three with `--activity all`, retained the hashes and timestamps for Stages 1–5, and rebuilt Stages 6–8. Repeat resume reused all stages. Resuming without an override preserved the saved selection, mixing `all` with a named activity failed without changing the checkpoint, and standalone value flow matched the pipeline byte for byte. A read-only check of `test/` verified that expanding its single-root checkpoint selects 12 eligible roots and restarts at Stage 6. The APK analysis in `test/` was not rerun.
- [x] **Stage-level Rich progress.** SDK fixture checks verified all eight stages in order, in-place terminal rendering, stage failure and cursor cleanup, non-TTY fallback, plain/verbose/quiet modes, standalone activity selection, and separation of progress from the stdout report path. Six new progress tests passed with Rich 13 and 15. Ten historical regression tests passed with the retired progress-output assertions updated in a temporary copy. The successful run reproduced 131 analysis artifacts from the previous CLI byte for byte.
- [x] **Review and resume progress.** A real SIGINT during fixture inference paused Stage 7, and resume verified the APK and restored stages 1–6. One saved request covered two cached windows. A simulated checkpoint write failure suppressed confirmation. Review checks verified full batch processing with failed windows and an early memory pause with skipped windows. The partial run reproduced 130 analysis artifacts byte for byte. The model transport used a test double.

- [x] **Single eligible activity prompt.** `uni1` saved `HomeActivity` as its only eligible root. The DEX index lacks the exported `RedirectActivity`, and the other 18 activities are nonexported. A fresh SDK fixture prompted in a pseudo-terminal with one eligible activity and saved the selection. The `uni1` checkpoint already has completed value flow and resumes at local review. All 10 tests passed.
- [x] **`uni1` RedirectActivity cross-check.** The inventory records the activity as exported, enabled, and permission-free. Verified the original APK SHA-256 and inspected all three DEX class-definition tables directly. Their 21,073 class definitions match the saved index counts, and none defines `com.auth0.react.RedirectActivity`. The DEX exclusion is consistent with the APK. The audit did not determine why the build retained the declaration.

- [x] **Exported activity inactivity timeout.** The shared activity prompt selects all after 10 seconds without keyboard input. Pseudo-terminal checks verified that typing, Backspace, and arrow keys each restart the timer, a valid Enter submits immediately, and terminal settings are restored after submission, timeout, and interruption. Explicit and noninteractive selections bypass the wait. All seven repository tests passed.

- [x] **Automatic resume.** Both pipeline command forms resume when the output directory contains a saved run. The CLI restores saved options and skips model selection for resumed runs. Verified a SIGINT during mock inference without the resume flag, reuse of the saved window and batch settings, reopening by output path alone, and rejection of a different APK without changing the run record. Seven unit tests passed.

- [x] **Resume interrupted runs.** The CLI restores saved options, verifies the APK and stage artifacts, and resumes at the first unfinished or invalid stage. The SDK fixture skipped Stages 1–5 on resume. A SIGINT during mock inference reused the first saved response and retried the in-flight request. Verified recovery after changing static, review, and report outputs, rejection of a different APK without changing the run record, adoption of a legacy pending run, writer exclusion, and terminal report paths. Six unit tests passed. Model interruption used a test double because this session could not bind a loopback listener.

- [x] Make `run` the default when the CLI receives an APK path or pipeline options. Python 3.9 CLI checks verified identical arguments for both forms, the default report endpoint, guided prompts, standalone routing, help, and version. Both forms produced byte-identical intake and manifest artifacts for the multidex fixture using an `apkanalyzer` test double. The full suite was unavailable in this checkout. The sandbox left empty ignored scratch directories.

- [x] Fixed Stage 7 model window counts. The original timeout check paused the bar at 4/6. The request failure handling verified below supersedes that pause behavior.

- [x] Redesign interactive stderr rendering. Number stages, show compact status icons and elapsed time, align progress details, and keep activity/model prompts readable on stderr. The selected model is echoed before analysis starts.
- [x] Stage entry and outcome logs go to stderr. Python and JVM work report counts. SDK and local-model waits show elapsed time. All 21 tests passed with the Android SDK and JADX. Checks covered interactive rendering, redirected stderr, stage ordering, failed intake, pending model review, and byte-identical pipeline and standalone artifacts.
- [x] Plan deduplicated behavior batches before inference and spool input packets to a temporary file. Show the fixed batch total, percentage, and request attempt. The fixture test double advanced from 0% to 100% across seven planned batches. Retry and terminal wait checks kept the denominator fixed. All 26 tests passed with the Android SDK and JADX.

### 1. APK intake and run contracts

Verified with unsigned Android SDK fixtures and CLI acceptance tests.

- [x] Define the CLI, versioned artifact schemas, and a small fixture APK with expected outputs. Record the APK hash, tool versions, and stage status per run.
- [x] **Intake agent · local tools.** Validate the APK and inventory every DEX file. Reject unsupported split APK inputs with a clear status.
- [x] **Pass check.** Process a multidex fixture and reject a malformed APK. A failed prerequisite must prevent dependent stages from starting.

Verified both CLI commands, SHA-256 values, deterministic output for the same APK, all version 1 schema constraints on fixture outputs, split and malformed input diagnostics, and blocked downstream stages. Stage 1 checks ZIP integrity, manifest structure and split declarations, and DEX headers. Full DEX parsing starts in Stage 3.

### 2. Manifest and exported components

- [x] **Manifest extraction agent · Android SDK.** Decode `AndroidManifest.xml` with `apkanalyzer`.
- [x] **Component inventory agent · XML and Android rules.** Record declared and effective export status, target SDK, enabled state, permissions, filters, and alias targets. Flag ambiguous declarations.
- [x] **Pass check.** Compare fixtures with explicit export flags, legacy defaults, disabled or permission-protected activities, and aliases against expected inventory records.

Verified six acceptance tests on Python 3.12.16, including a fixture built with Android SDK Build Tools 34.0.0 and decoded by Command-Line Tools 24.0. Checked all five component types, modern export ambiguity, provider permission rules, standalone agents, and blocked stages on extraction failure. The documented pipeline command discovered the SDK and inventoried eight components. Manifest-only results omit device overrides and caller permission grants.

### 3. DEX index and activity roots

- [x] **Audit activity launch eligibility.** An SDK-built fixture verified that the prompt excludes explicitly disabled and nonexported aliases. An activity with an inherited application permission and an alias with its own permission both reached the prompt, review planning, and the HTML report. An exported activity with a missing implementation appeared in the prompt with no resolved callbacks. Source inspection also confirmed that the root filter accepts unresolved enabled state. The report passed with model review pending against an unavailable endpoint. The audit used static APK analysis and did not launch the fixture on a device.
- [x] **Activity launch eligibility.** Only exported, enabled, permission-free activities and aliases with a concrete DEX implementation become roots. Inventory records manifest and DEX exclusion reasons, which explicit selection reports. Nine tests passed. SDK fixtures verified prompt filtering, standalone selection and legacy inventory support, empty-root reporting, and a resumed run that rebuilt roots and removed permission-protected entries from the active review index and report. A second resume reused the rebuilt artifacts. No APK was launched on a device.

- [x] **DEX indexing agent · JVM.** Index class hierarchies, methods, and invocation instructions across all DEX files. Use full method descriptors and retain the DEX file and instruction offset for each call site.
- [x] **Entry point agent · JVM.** Resolve configured activity lifecycle callbacks, including inherited app implementations. Keep each alias as a distinct root mapped to its target.
- [x] **Pass check.** Resolve an inherited callback and a cross-DEX invoke. Confirm overloaded methods get distinct IDs and an alias maps to the expected callback.

All eight acceptance tests passed on Python 3.12.16 with JADX 1.5.7 and Android Studio JDK 25. The SDK fixture verified both overloaded cross-DEX references and their offsets against `dexdump`. The activity and its alias resolve to the same inherited callback. The checks also covered disabled aliases, an external superclass, standalone artifact parity, and downstream blocking after a DEX checksum failure. The default CLI smoke test resolved two roots with eight configured signatures. Invocation targets that require dynamic resolution remain open for later analysis.

### 4. Reachable call graph

- [x] **Dispatch resolution agent · JVM.** Resolve direct targets and list candidates for virtual and interface calls. Record unresolved framework, reflection, native, and dynamically loaded edges where detectable.
- [x] **Graph traversal agent · graph code.** Traverse per root until no new reachable methods remain. Preserve cycles, shared methods, and edge provenance. Write `call-graph.json` and flag any interrupted traversal.
- [x] **Pass check.** Verify per-root reachability, a recursive cycle, an interface dispatch with multiple candidates, and an unresolved edge.

All ten acceptance tests passed. The SDK fixture verified distinct activity roots, alias reachability, shared methods, recursion, multiple interface and virtual candidates, and preserved call-site offsets. Checks also covered framework, native, reflection, and dynamic loading boundaries, byte-identical standalone outputs, mismatched APK hashes, and simulated traversal interruption. The default pipeline reached both overloaded cross-DEX methods on the Stage 3 fixture. Dispatch uses the indexed APK class hierarchy. Runtime receiver types, external implementations, and indirect calls can affect coverage.

### 5. Intent and Bundle read sites

- [x] **Fix input discovery heap exhaustion when resuming `geico`.** Stage 5 streams the 3.2 GiB graph and retains only the call-site and reachability fields it needs. The checkout CLI verified the APK at the checkpoint path, restored Stages 1–4, and passed Stage 5 in 5.9 seconds using the default heap. Java 17 target compilation passed. The Stage 6 fixture's input discovery output matched the saved artifact byte for byte. The Stage 5 fixture passed all eight stages offline.
- [ ] **Finish the `geico` resume.** Stage 6 initially exhausted the heap while converting the graph from a JSON tree to Java records. Direct record loading passed Java 17 compilation and fixture verification. Fixture input and value-flow artifacts matched their baselines byte for byte. Input discovery also passed checks for reordered graph sections, mismatched hashes, interrupted traversal, duplicate offsets, and unknown callers. The installed launcher passed all eight fixture stages offline. Its Java source matched the checkout. Both fixes were installed from an offline wheel after setuptools hit a filesystem restriction. The `geico` retry restored Stages 1–5 and entered callback analysis. At the last check the process still held the pipeline lock, root 1 of 5 had completed zero of 18 callback analyses, and no report existed. The sandbox denied live JVM sampling and attachment. Verification of Stages 6–8 is pending.
- [x] **Input discovery agent · JVM.** Find supported Intent and Bundle getters, including Intent data URI reads, in the reachable graph. Record the method, offset, known key when applicable, and receiver origin. Distinguish the `onNewIntent` argument, `getIntent()`, saved state, and unknown bundles.
- [x] **Pass check.** Identify direct extras, reads from the `getExtras()` bundle, saved-state reads, and data URI reads. Preserve unknown keys and origins explicitly.

All 11 acceptance tests passed on Python 3.12.16 with JADX 1.5.7 and Android SDK Build Tools 34.0.0. The Stage 5 fixture verified 13 read sites, including a nested Bundle, both Intent entry origins, saved state, switch-dependent keys, and an exception handler. The artifact matched byte for byte between the default pipeline and standalone command. Checks verified edge offsets and root references, rejected mismatched or interrupted graphs, and confirmed an empty read list for the multidex fixture. Key and receiver tracking is intraprocedural. Calls through application methods, field reads, and conflicting register states can leave keys or origins unknown.

### 6. Downstream value flow

- [ ] **Reduce retained heap during large callback analyses.** The all-activity `geico` run exhausted the default Java heap inside `Focus.invoke` after 8m 17s in Stage 6. Stage 6 now shares repeated graph strings, retains evidence only for argument slots and values tied to input reads, requeues callers when their input summaries change, and releases call summaries after each callback. In graph-only validation, the previous build retained 4,373.3 MiB after garbage collection and the new build retained 591.6 MiB. The new build passed graph validation with a 1 GiB limit. Java 17 target compilation passed. Value-flow JSON matched byte for byte on two fixtures and the saved 16,337-method APK. The updated installed launcher passed all eight Stage 6 fixture stages offline. The user's single-activity retry with the previous build also exhausted the heap inside callback analysis. A separate all-activity replay reused Stages 1–5 and passed the previous failure time. At about 12m 32s of JVM runtime, it held about 3.4 GiB after a mixed collection and had completed zero of 18 callbacks for the first activity. The replay remains active in the build directory. The original `geico` checkpoint retains the single-activity retry. Full Stage 6 verification is pending.
- [x] **Reduce Stage 6 allocation and repeated summary scans.** Register joins and cached input-slot summaries matched the original output byte for byte on the SDK fixture and a saved APK with 16,337 reachable methods. All 4,096 register-join checks passed. Warmed fixture allocation fell about 14%. The saved APK averaged 13.10 seconds versus 15.90 seconds in two precompiled JVM runs per variant. Peak RSS increased from 803–850 MiB to 853–855 MiB. The original slow checkpoint is missing from this checkout.
- [x] **Evaluate more selective field reanalysis.** The saved APK profile recorded 31,273 field-triggered requeues in one callback. The experimental dependency filter preserved byte-identical output on the fixture and saved APK but skipped only 14 analyses and produced no repeatable wall-time gain. Removed the experimental filter and verified that the final source matches the benchmarked allocation-only version.

- [x] **Diagnose the zero review graphs in `test/`.** All eight stages passed with no diagnostics. The APK and all 11 checkpoint artifact hashes matched. `DocumentViewActivity` was the only selected root. Stage 5 recorded 460 candidate reads across 12 eligible roots, with 450 reachable from the selected root. Stage 6 linked none to that root's incoming Intent. The review planner reproduced zero graphs from the saved traces, consistent with zero windows and model requests. Direct DEX inspection found no Intent calls in the selected activity or its two nested listeners. Its `onCreate` gets the image from `DataManager.getSelectedImage()`. Indirect runtime paths and the other 11 roots remain outside this verification.
- [x] **Sample the live Stage 6 run on December 14, 2026.** At 17:26 and 17:56 elapsed, PID 5417 was runnable inside the Stage 6 worklist. Over 30 seconds the main thread consumed 29.4 CPU seconds and G1 garbage collection threads consumed 29.1 CPU seconds. The main thread moved between registering call-context dependencies and merging returned values. Resident memory held near 6.3 GiB. The copied snapshot's `0/1` marker updates when the selected root finishes. The lock check applied only to the copy.

- [x] **Value flow agent · JVM.** Follow candidate values through supported assignments, arguments, returns, and fields. Record readers, forwarding methods, consumers, and where tracking stops.
- [x] **Pass check.** Follow a value through multiple methods and a return, keep unrelated values out of the trace, and report a boundary where flow cannot be resolved.
- [x] **Coverage and review handoff.** Check explicit call-site coverage in reachable DEX methods and test alternate branches and dispatch candidates. Carry per-root unresolved calls and stable read, method, and edge references into the review evidence.

All 12 acceptance tests passed. Compilation with `javac --release 17` and default Stage 3, 4, and 6 pipeline runs also passed. Stage 6 produced nine input traces and 76 evidence records on the SDK fixture. It checked 51 explicit call sites for both the activity and its alias and two for the separate activity. The regression test rejects a graph with a missing DEX invoke and an input read with a mismatched edge. It verifies two interface implementations, recursion, call-site-specific returns, wide and range arguments, static and instance fields, local handlers, array element reads, modeled String and URI operations, and unrelated values excluded from the trace. Standalone and pipeline outputs matched byte for byte.

Expanded the default activity entries to include construction, additional lifecycle callbacks, saved-state overloads, and activity results. Input discovery recognizes inherited getters on indexed Intent subclasses. The review contract is documented in [README.md](README.md#value-flow-and-review-evidence). It covers input, root, method, and call references, argument positions, and per-root limits. Dispatch remains conservative and field writes join by declaration per root. Opaque calls, dynamic dispatch mechanisms such as reflection, implicit class initialization, and callbacks delivered through unmodeled framework paths remain coverage gaps.

### 7. Local AI review

- [x] **Preserve Stage 7 batch numbering on resume.** Keep the full batch plan and resume at the first batch with unfinished work. The simulated interruption at batch 2 of 3 resumed at batch 2 of 3 with one saved batch already counted. A partial-response replay sent only the missing window in batch 2 and skipped the cached batch 3. Fully cached replay reached 100% with no model requests. All seven repository tests passed. Verification used a model test double.

- [x] Removed the default model inference socket timeout. CLI checks with a mock transport verified that omission and zero pass an unlimited timeout, positive values pass through in seconds, and invalid values are rejected. A simulated socket timeout still produces the model request diagnostic. Model discovery retains its five-second timeout. The `test4` model run was not repeated.

- [x] Diagnosed the incomplete `test4` review. The index and result artifacts show 18 successful model requests, a timeout on request 19, and 21 planned requests left unsubmitted by the earlier pause behavior. Static analysis and report assembly passed. The timeout aligned with the 90-second default, but the run artifacts do not establish why the model server stalled.

- [x] Stage 7 advances after a submitted request fails, retains valid results from partial responses, and records skipped windows in Markdown and JSON. A Python 3.9.6 CLI fixture with a simulated model transport verified five numbered requests through completion. It covered a timeout, HTTP 500, a partial response, a model error, and a later success. Both reports identified the seven skipped windows. Repeated rendering matched byte for byte, legacy indexes still rendered, and resuming reused successful windows. A separate check verified the host memory pause before submission. Fixture-wide live model verification remains open in Stage 8.

- [x] Optimized Stage 7 and verified memory safeguards. The old planner would submit 180 requests on the Stage 6 fixture. The test double used 10 requests with single-window behavior review and 7 with batching. The live batched run completed 98 windows in 9 requests and 88.6 seconds, including retries. A focused live check recovered the fixture's Boolean branch and `1L` addition with the expected citations. All 25 tests passed with the Android SDK and JADX, including partial-response retries, host memory pressure, model memory errors, context overload, and request and response size limits.

The agreed server URL is `http://127.0.0.1:1234`. An earlier sandbox request to `/v1/models` returned HTTP 403 with `not_allowed_local`. A later check received four model IDs and generated a response through `/v1/chat/completions`. The adapter also received and validated structured fixture responses from both review agents.

- [x] Connect the agreed model through a local adapter with timeouts and response schema validation. Use a test double until the model is available. Supply focused evidence and optional JADX snippets.
- [x] **Usage review agent.** Classify recognized reads, forwarding, and consumers from static evidence. Preserve uncertainty around opaque operations and cite evidence IDs.
- [x] **Behavior explanation agent · local AI.** Explain applicable defaults, validation, branching, transformations, and forwarding. Cite evidence and flag uncertainty.
- [x] **Pass check.** Compare real-model output against known fixture behavior. Check malformed responses and references to missing evidence. Preserve deterministic artifacts and mark review pending when the model is unavailable.

Verified both agents using two representative fixture chains with focused source excerpts. The live model cited the Boolean extra's `false` default and conditional use. It also cited the addition of `1L` and the argument forwarded to `Helpers.number`. Four results were stored separately and a repeat run reused all four. The checks validate the response schema and citation scope. Model claims still require review for semantic accuracy. The fixture-wide live run remains part of Stage 8.

Approved review design.

- Build each review item from one exported root, one input read, and one evidence-supported call chain. Keep aliases and alternative dispatch targets distinct. Use call-site IDs and control-flow evidence to establish ordering. Mark recursion, unresolved calls, and field joins where a precise chain cannot be established.
- Use static classification for usage and routine transfers. Deduplicate equivalent behavior windows and batch them within the request budget. Run one inference request at a time, check host memory when supported, and pause on model memory errors. Split long chains at call boundaries with shared evidence IDs and include only relevant source snippets.
- Validate each response as structured data. Require claims to cite evidence included in the request. Allow explicit unknowns. Treat APK strings and decompiled code as data. Save the two validated results and their statuses per item, and keep an index of completed and pending work so a retry can resume by item and query.
- Extend fixture checks to cover distinct dispatch candidates, recursion, long-chain splitting, missing or foreign citations, and resume after a model failure. Use an available local model for the live fixture check.

### Proposed correction to Stages 5–7 · Exported activity Intent provenance

Status: source-linked tracing and default review filtering are verified. The APK passed the 10-method acceptance check. The Stage 8 standalone report rendered the saved APK analysis.

`app-debug.apk` has one exported activity and 16 resolved entry methods, including 13 inherited from AndroidX. Static reachability found 94 read sites. The app's `handleDeepLink(Intent)` contains one `Intent.getData()` read, currently marked `unknown`. The call graph shows `onCreate` calling `getIntent()` and `handleDeepLink(Intent)`, and `onNewIntent` calling the same helper. Verify the argument registers when adding the regression. A snapshot recorded 7,514 review chain files for that one read. The run later reported `local_review_interrupted`.

Stage 5 currently tracks receiver origin within each method, so a helper parameter loses the link to the activity entry. Stage 6 then seeds value flow from every reachable read. Its parameter bindings merge callers per target and argument position within a root. Its field bindings also merge by declaration within a root. Together with class-hierarchy dispatch, these joins can attach unrelated call contexts to a read. Stage 7 now groups downstream evidence, but its representative route to the reader is still based on reachability.

- [x] **Model lifecycle handoffs.** The fixture verified a first read in `onStart`, an `onCreate` field write read in `onResume`, and both outcomes of conditional `setIntent()` on redelivery. Fresh launch, restart, and redelivery use distinct callback sequences on the same activity instance. Repeated and unmodeled framework sequences remain coverage limits. [Android lifecycle](https://developer.android.com/guide/components/activities/activity-lifecycle) · [Activity API](https://developer.android.com/reference/android/app/Activity#getIntent())
- [x] **Hand off the source candidates.** Stage 6 uses the existing Stage 4 callback and invoke references together with Stage 5 getter candidates. It verifies the `getIntent()` receiver and the `onNewIntent` argument before adding a trace. The fixture verified a helper with no Intent argument and preserved separate alias roots. Stage 5 still inventories saved-state, activity-result, and unknown-origin reads. Stage 6 leaves unlinked candidates with empty root lists.
- [x] **Follow source-linked invocations in Stage 6.** The fixture verified exact DEX argument slots, independent calls to the same helper, matching returns, inherited reachability, recursion, and static and current-activity field transfers. The APK run verified exact platform `String` receiver filtering. Ambiguous dispatch, per-instance field joins, opaque operations, and unmodeled Intent copies remain coverage limits.
- [x] **Group shared continuations in Stage 7.** Write one graph per root and read with one segment per method and call link. Preserve alternative dispatch, recursion, and disconnected evidence. All 13 review tests passed using workspace scratch directories. Replaying `runs/review3` produced 94 graphs, including one for `handleDeepLink`, and preserved all 1,058,838 read-to-evidence references exactly once per graph. The replay used the existing Stage 6 artifacts and did not submit model requests. The handler graph still contains 1,342 candidate methods pending tighter upstream provenance.
- [x] **Plan review from the source-linked evidence graph.** Stage 7 validates the supplied DEX entry paths, preserves both origins, and filters candidates without linked roots. Tests verified shared continuations and distinct dispatch and consumer references. The index and CLI report graph and APK method counts separately from windows and requests.
- [x] **Verify on `app-debug.apk`.** The pipeline traced both `onCreate` via `getIntent()` and `onNewIntent` via its argument into `handleDeepLink`. Static usage review completed with one graph, eight distinct APK methods, 11 windows, and zero model requests. Of 94 getter candidates, 93 had no linked incoming source. The standalone value-flow rerun reproduced the pipeline artifact byte for byte.
- [x] **Verify precision and coverage on focused fixtures.** All 28 tests passed with the Android SDK and JADX. The suite covered a helper called with an incoming Intent and an unrelated Intent, argument-slot precision, distinct returns, lifecycle field flow, saved-state and Intent-derived Bundle discovery, inheritance, aliases, recursion, and review grouping. Fourteen review tests passed after adding the graph and method metrics. Workspace permissions prevented automatic scratch-directory cleanup.

### 8. Report and end-to-end verification

- [x] **HTML report and terminal path.** Stage 8 writes a self-contained `report.html` and prints its absolute path in both CLI routes. The compiled APK completed Stage 8 with pending model review. The standalone replay reproduced the HTML and JSON byte for byte. Verified HTML classes, escaped text, relative evidence links, output paths containing spaces, and light and dark highlight contrast. Chrome and Firefox exited during headless screenshot checks.
- [x] **Show verified input field names.** Recover a literal query key through unambiguous DEX definitions. The compiled fixture displayed a literal containing HTML-sensitive characters and retained the typed signature for both a dynamic key and a key assigned on conflicting paths.
- [x] **Show destination argument roles and guards.** Label tracked WebView argument roles inline. The compiled fixture verified a Boolean guard's true and false outcomes and kept the guard unverified when the two arms rejoined before the call. Guard proofs are limited to directly tested Boolean return values in the same method. Four Python report tests and Java 17 target compilation passed.

- [x] **Intent usage call trees.** Each read shows sibling operations, nested app calls carrying the value, and tracked operand positions. The tree marks alternate dispatch, recursion, shared continuations, and unresolved boundaries. Three focused tests passed for sibling file, WebView, and logging uses, nested handoffs, return-only calls, recursion, dispatch, and display limits. Static and pending fixture reports repeated byte for byte with valid evidence IDs and links. Their JSON matched the previous renderer output byte for byte. Updated the condensed HomeActivity reference.

- [x] **Stacked Intent paths.** Replaced the wide Markdown table with indented entry paths and separate observed-use lists per input. Verified the saved Stage 6 fixture with static evidence and seven pending review queries. Both evidence JSON files matched the prior output byte for byte. Repeat rendering, evidence links, path limits, empty traces, and a 48-column text preview passed. Updated the condensed HomeActivity reference to the same layout.

- [x] **Intent usage summary.** The Markdown groups repeated reads per component and shows entry callbacks, readers, and up to three representative uses per input. It prioritizes recognized destinations and checks, identifies tracked call operands, and links the full JSON. Replayed the selected Stage 6 fixture with no review and with seven pending model queries. Verified evidence links, byte-identical repeat output, JSON parity with the previous assembler, duplicate and unresolved keys, an empty trace, and destination ranking. The fixture Markdown dropped from 136 lines to 26. Condensed the supplied HomeActivity reference into a 12-line summary.

Status: report assembly and fixture acceptance are complete. The Stage 6 fixture passed report assembly with a live local model and with the model unavailable. Both reports reproduced byte for byte from the saved artifacts. Earlier SDK-backed checks covered alias and call references, invalid citation rejection, static-only reports, focused-root coverage, and a multidex fixture with zero reads.

Guided and interactive explicit-run model selection now runs inside the progress console, so the available model list renders before the selection prompt.

Stage 7 progress now separates review windows from model batches and records both counts in `local-review/index.json`.

- [x] **Report assembly agent · validation and rendering.** Write `intent-usage.json` and `report.md` with representative root-to-use paths, evidence references, and coverage gaps.
- [x] **Show behavior explanations in Markdown.** List distinct validated local-model claims beside each input trace and link each claim to the supporting review result. Focused checks passed for Markdown escaping and repeated claims. Live fixture replay displayed the Boolean branch and the `String.trim()` transformation with working evidence links. The JSON report remained byte-identical after the Markdown change.
- [x] **Pass check.** The Stage 6 fixture ran through the default CLI with Android SDK Command-Line Tools 24.0, JADX 1.5.7, and the Android Studio JDK. The live model reviewed 14 windows in seven requests, and all eight stages passed. With the model unavailable, Stage 7 recorded 14 pending queries and Stage 8 still passed and wrote both reports. Static artifacts matched across runs. Report replay verified all Markdown links, review citations, and byte-identical output for each saved run.
- [x] **Show consumer calls in Markdown.** In `runs/app-report-20261212-203034`, Stage 6 tracked the URL argument at `WebView.loadUrl(String)`. The Markdown grouped evidence by caller and omitted the target. The report now shows the declared target, call site, argument words, and evidence IDs. All 29 tests passed, including coverage for modeled and external calls. Replayed the saved analysis into `runs/app-report-20261212-203034-rendered` and verified the redelivery entry, the tracked call at offset 67, matching static evidence, and byte-identical repeated output. The saved model review still has one pending query.
- [x] **Shorten Markdown paths.** Present entry callbacks, input reads, and downstream uses in Java style. Keep full descriptors and review evidence in linked JSON. All 30 tests passed. The saved WebView run rendered in 27 lines instead of 128. Repeated rendering matched byte for byte, and the evidence JSON matched the previous rendering. The saved trace has a query-parameter call signature but no literal argument for that call, so Markdown displays `Uri.getQueryParameter(String)`.

## Planned outputs

| File | Contents |
| --- | --- |
| `AndroidManifest.xml` | Decoded APK manifest |
| `run.json` | APK hash, tool versions, stage status, and diagnostics |
| `apk-inventory.json` | Schema version, APK hash, and DEX member names, sizes, hashes, versions, and classpath indices |
| `component-inventory.json` | Schema version, manifest component declarations, inferred defaults, and warnings |
| `dex-index.json` | Schema version, APK hash, class hierarchy, method descriptors, and invocation offsets |
| `activity-roots.json` | Schema version, APK hash, exported activity and alias roots, and lifecycle callback resolution |
| `dispatch.json` | Schema version, APK hash, canonical methods, call-site targets, and unresolved dispatch reasons |
| `call-graph.json` | Schema version, component inventory, activity roots, method signatures, call-site edges, and unresolved edges |
| `input-reads.json` | Schema version, APK hash, reachable read sites, getter and key status, receiver origin, and call graph references |
| `value-flow.json` | Per-root read traces, evidence for forwarding and consumption, coverage boundaries, and verified query and guard facts |
| `local-review/index.json` | Model and per-window query statuses with references to each review result |
| `local-review/<chain>/chain.json` | Exported root, input read, linked calls, and evidence references |
| `local-review/<chain>/<window>/<agent>-<request>.json` | One usage or behavior result with citations and validation status |
| `intent-usage.json` | Schema version, input origins, value-flow evidence, and local AI annotations |
| `report.html` | Color-coded call trees, verified input and guard annotations, and coverage limits |

## Progress log

| State | Work | Verification or next decision |
| --- | --- | --- |
| Planning complete | Created the tracker and the per-step update rule in `AGENTS.md`. | Verified the plan link. |
| Plan revised | Split implementation into eight stages and added a pass check for each. | Verified stage numbering, pass checks, and the approval gate. |
| Pending approval | First-release scope and implementation checklist. | Review the open decisions above before starting implementation. |
| Approved | First-release scope and implementation checklist. | Include Intent data URIs. Choose the local model before Stage 7. |
| In progress | Stage 1 contracts and APK intake. | Verify multidex intake, malformed APK rejection, and prerequisite handling. |
| Defined | Stage 1 CLI and version 1 JSON contracts. | Check the emitted artifacts against the contracts during fixture verification. |
| Implemented | APK validation, split detection, and DEX inventory. | Fixture build and CLI acceptance checks are pending. |
| Built | SDK-generated multidex and split fixtures, plus malformed input and expected results. | The first build generated both APKs. Host permissions blocked deletion of the temporary directory. |
| Verified | Stage 1 contracts and APK intake. | Rebuilt the fixtures with Android SDK Build Tools 34.0.0 and passed all three acceptance tests on Python 3.9.6. PyPI access blocked installation of the independent JSON Schema validator. A standard-library check exercised every constraint in both schemas. The first build left an empty temporary directory tree. |
| Verified | Stage 2 manifest extraction and component inventory. | Passed fixture and CLI checks with the installed Android SDK and Python 3.12.16. |
| Verified | Stage 3 DEX index and activity roots. | Verified inherited callbacks, distinct aliases, overloaded cross-DEX invocations, and DEX failure handling. |
| In progress | Stage 4 dispatch resolution and call graph traversal. | Verify root reachability, recursion, interface candidates, and unresolved edges. |
| Implemented | Stage 4 JVM dispatch, per-root traversal, and standalone CLI agents. | The first SDK fixture run produced interface defaults, virtual overrides, a recursive cycle, and unresolved boundaries. Standalone parity and interruption checks are pending. |
| Verified | Stage 4 dispatch and reachable call graph. | Passed all ten acceptance tests and the default multidex pipeline smoke test. |
| In progress | Stage 5 reachable Intent and Bundle read discovery. | Verify getter signatures, key and receiver tracking, and standalone output parity. |
| Implemented | Stage 5 JVM discovery, pipeline integration, and a standalone CLI command. | The first SDK fixture scan found 13 reads. Acceptance and regression checks are in progress. |
| Verified | Stage 5 reachable Intent and Bundle read discovery. | Passed all 11 tests, standalone parity, and the multidex pipeline smoke test. |
| In progress | Stage 6 downstream value flow. | Verify value propagation through calls, returns, and fields, with explicit analysis boundaries. |
| Implemented | Stage 6 JVM summaries, review evidence, and call-site coverage validation. | The Stage 5 fixture runs through value flow. Verify cross-method values and coverage regressions against a dedicated SDK fixture. |
| Verified | Stage 6 value propagation, expanded activity entries, call mapping checks, and review handoff. | Passed all 12 acceptance tests, standalone parity, Java 17 target compilation, and default pipeline smoke tests. The local model decision remains open for Stage 7. |
| In progress | Stage 7 evidence preparation and response validation. | The server URL is recorded. Sandbox policy blocked model listing, so the model ID and real-model check remain open. |
| Verified | Stage 7 local server access. | Listed four models and generated a short response from the Codex shell. The project model choice and real-model fixture check remain open. |
| Proposed | Stage 7 per-chain review design. | Checked the proposal against the Stage 6 evidence contract and fixture. Review design confirmation, model selection, and implementation checks remain open. |
| In progress | Stage 7 per-chain review. | Begin implementation using the verified local model and the per-chain design. |
| Implemented | Stage 7 review planner, loopback adapter, standalone agents, and pipeline integration. | The CLI exposes both agents. Citation, splitting, retry, and fixture checks are in progress. The sandboxed test run cannot access the SDK or JADX. |
| Verified | Stage 7 deterministic checks and offline review. | Built the Stage 6 fixture artifacts using approved SDK and JADX access. The test double verified alternative targets, aliases, recursion, prompt budgets, citation rejection, snippet scoping, and resume. The standalone CLI marked review pending against an unavailable loopback port. |
| Verified | Stage 7 offline pipeline. | The CLI left 90 review windows pending when the model was unavailable. The call graph, input reads, and value-flow artifacts matched the baseline byte for byte. All 18 tests passed with the SDK and JADX. |
| Verified | Stage 7 live fixture review. | Both agents matched the expected behavior for two representative chains. Four stored results were reused on retry. The host denied removal of empty intermediate scratch directories. |
| Verified | Stage 7 static classification, batching, and memory guards. | The live model completed all 98 fixture windows in 9 requests. The full test suite passed with 25 tests. |
| Diagnosed | High Stage 7 review-chain count on `app-debug.apk`. | Matched the APK hash to `runs/review3`. One exported root resolves 16 entry methods, reaches 16,337 methods, and yields 94 static read sites. A snapshot contained 7,514 chain files for the activity's single `Intent.getData()` read while review was marked running. The planner enumerates downstream call-site and dispatch combinations before deduplicating model work. The final chain and request totals remain unverified. |
| Proposed | Track exported activity Intent provenance before planning review. | Checked the application call edges, read origins, and implementation of parameter bindings and chain enumeration. Review approval, DEX register verification, and acceptance checks remain open. |
| Verified | Stage 7 review graph grouping. | Verified repeated continuations, separate dispatch links, recursion, alias deduplication, prompt budgets, and batch retry behavior in 13 tests. The full test run passed 21 tests and skipped six checks requiring Android tooling. Workspace permissions blocked standard temporary directory cleanup, so tests used dedicated scratch directories. The APK artifact replay verified graph counts and evidence integrity. |
| Implemented | Source-linked activity Intent tracing and review filtering. | The first focused APK replay found one incoming read with launch and redelivery paths. Exact `String` dispatch narrowed the trace to six downstream APK methods plus two entry methods. The SDK fixture and all 14 focused tests passed. Full pipeline verification is in progress. |
| Verified | Source-linked activity Intent tracing and review filtering. | Passed all 28 tests, repeated the APK value-flow artifact byte for byte, and completed static review with one graph and eight APK methods. |
| In progress | Stage 8 report assembly. | Wire the standalone and pipeline commands, then verify reports with complete and pending model review. |
| Implemented | Stage 8 validation and Markdown and JSON rendering. | The offline fixture wrote both reports after model review went pending. Standalone rendering also passed against the existing APK analysis. |
| Verified | Stage 8 report assembly. | All 29 tests passed. The fixture checks covered complete test-double review, pending review, cross-file references, and deterministic report replay. |
| Blocked | Stage 8 fixture-wide live model check. | Sandbox policy blocked access to `127.0.0.1:1234`. The actual CLI run marked local review pending and report assembly passed. |
| Verified | Repository hygiene and minimal usage documentation. | Added `.gitignore` for generated analysis, build, cache, and local files. Reduced `README.md` to the tool's run command. |
| Verified | Report location in usage documentation. | README now runs through report assembly and points to `runs/app/report.md`. |
| Verified | Pipeline overview in usage documentation. | README now shows each stage, its purpose, and primary output in a compact pipeline table. |
| Verified | Setup and local AI configuration in usage documentation. | README now lists Python and external tool requirements, virtual-environment setup, model defaults, override flags, and pending-review behavior. |
| Verified | Default report-stage execution command in usage documentation. | README commands omit `--through report`; the default run reaches report assembly. |
| Implemented | Guided one-command CLI. | No-argument `python3 -m intent_hunter` asks for APK, output folder, fallback host, and a model selected from `/v1/models`; default pipeline reaches report. |
| Verified | Guided CLI. | Python compilation and all 30 tests passed. Generated-folder cleanup was attempted, but filesystem permissions blocked deletion; ignored artifacts remain outside tracked source. |
| Implemented | Installable console command. | Added `pyproject.toml`; `pipx install .` exposes `intent-hunter` in PATH and packages `DexStage.java`. |
| Verified | Local install verification. | Reinstalled with `pipx install .`; `/Users/bgajera@netspi.com/.local/bin/intent-hunter` resolves in PATH and reports version `0.1.0`. |
| Updated | Installation documentation. | README now documents fresh `pipx` reinstall and clean `pip` virtual-environment installation. |
| Fixed | Model-host preflight. | Interactive `run` now checks `/v1/models` before review and asks for another host when default or supplied host is unavailable. |
| Verified | Packaging hygiene. | Ignored generated `*.egg-info/` metadata; Python compilation, CLI version, and diff checks pass. |
| Verified | Complete interactive argument handling. | Explicit `run` commands now prompt for missing APK/output/model values and validate missing or unreachable model hosts. All 30 tests pass. |
| Fixed | Large-APK JVM timeout. | Removed the fixed 180-second cap. JVM stages run until completion by default; `--jvm-timeout N` enables an explicit cap. All 30 tests pass. |
| Implemented | Value-flow activity selection. | Terminal runs select one or more exported activity roots, with `a` for all; `--activity` supports scripted selection. JVM value flow filters graph methods and roots before analysis. Fixture selection verified with one root; all 30 tests pass. |
| Updated | Multi-activity selection before Stage 6. | Selection now occurs after Stage 5 and before Stage 6 status starts. Scripted runs accept repeated or comma-separated `--activity` values, deduplicate them, and reject unknown or empty selections. |
| Scope updated | Removed FlowDroid implementation and verification and the HomeActivity reference replay from the current plan at the user's request. | |
| Verified | Added [GUI-INTEGRATION-HANDOFF.md](GUI-INTEGRATION-HANDOFF.md) for refactoring the legacy GUI ahead of a future integration. | Verified all eight repository links, checked arguments against CLI help, and checked resume, exit status, and report output against current source. GUI compatibility remains to be verified in the legacy repository. |
