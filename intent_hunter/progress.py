"""Render analysis progress and outcomes on stderr."""

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from shlex import join
import sys
from threading import Event, Thread
from time import monotonic
from typing import Optional

from rich.columns import Columns
from rich.console import Console, Group
from rich.live import Live
from rich.progress_bar import ProgressBar
from rich.spinner import Spinner
from rich.text import Text


_current = ContextVar("intent_hunter_progress", default=None)

STAGES = {
    "intake": "APK intake",
    "manifest": "Manifest analysis",
    "dex_index": "DEX indexing",
    "call_graph": "Call graph",
    "input_discovery": "Input discovery",
    "value_flow": "Value-flow analysis",
    "local_review": "Local AI review",
    "report": "Report generation",
}

OUTCOMES = {
    "running": ("⠋", ">", "cyan", ""),
    "passed": ("✓", "+", "green", ""),
    "pending": ("!", "!", "yellow", ""),
    "interrupted": ("!", "!", "yellow", " paused"),
    "failed": ("✗", "x", "red", " failed"),
    "waiting": ("○", "o", "dim", ""),
    "restored": ("↻", ">", "cyan", ""),
}

# Completed operation events that describe useful stage totals.
METRICS = {
    "Checking ZIP members": ("ZIP entry validated", "ZIP entries validated"),
    "Scanning manifest declarations": ("declaration scanned", "declarations scanned"),
    "Reading DEX members": ("DEX file", "DEX files"),
    "Checking dispatch methods": ("dispatch method", "dispatch methods"),
    "Traversing activity roots": ("root traversed", "roots traversed"),
    "Scanning methods for input reads": ("method scanned", "methods scanned"),
    "Analyzed value-flow roots": ("root analyzed", "roots analyzed"),
}


def duration(seconds):
    if seconds < 59.95:
        return f"{seconds:.1f}s"
    minutes, seconds = divmod(round(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours}h {minutes:02d}m {seconds:02d}s"
    return f"{minutes}m {seconds:02d}s"


def units(count, singular, plural):
    return f"{count:,} {singular if count == 1 else plural}"


@dataclass
class Work:
    label: str
    done: Optional[int]
    total: Optional[int]
    started: float
    initial: Optional[int]


@dataclass
class Stage:
    name: str
    started: float = field(default_factory=monotonic)
    work: Optional[Work] = None
    metrics: dict = field(default_factory=dict)
    details: list = field(default_factory=list)
    review: Optional[dict] = None


class Renderer:
    def __init__(self, stream, *, plain, verbose, quiet):
        stream = sys.stderr if stream is None else stream
        line_based = plain or not stream.isatty()
        self.console = Console(stderr=True, file=stream, force_terminal=False if line_based else None,
                               force_interactive=False if line_based else None,
                               markup=False, highlight=False)
        self.interactive = self.console.is_interactive and self.console.is_terminal and not self.console.is_dumb_terminal
        self.ascii = self.console.options.ascii_only
        self.verbose = verbose
        self.quiet = quiet
        self.live = None
        self.active = None
        self.started = monotonic()
        self.pipeline = ()
        self.out = None
        self.next_log = 0
        self.next_review_log = 0
        self.spinner = Spinner("dots", style="cyan")

    def write(self, message, style=None):
        self.console.print(Text(message, style=style or ""), soft_wrap=True)

    def line(self, status, label, elapsed=None):
        symbol, ascii_symbol, color, suffix = OUTCOMES[status]
        line = Text("  ")
        line.append(ascii_symbol if self.ascii else symbol, style=color)
        line.append(f" {label}{suffix}")
        if elapsed is not None:
            time = duration(elapsed)
            padding = max(2, min(self.console.width, 44) - line.cell_len - len(time))
            line.append(" " * padding + time, style="dim")
        return line

    def label(self, name):
        key = name.replace("-", "_")
        if key in STAGES:
            return f"[{tuple(STAGES).index(key) + 1}/{len(STAGES)}] {STAGES[key]}"
        return name.replace("_", "-")

    def start_live(self):
        if self.interactive and not self.quiet and self.active is not None:
            self.live = Live(console=self.console, get_renderable=self.frame, transient=True,
                             redirect_stdout=False, redirect_stderr=False, refresh_per_second=8)
            self.live.start(refresh=True)

    def stop_live(self):
        if self.live is not None:
            live, self.live = self.live, None
            live.stop()

    def header(self, apk, out, model, through, size=None, restored=None, verified=False):
        self.out = out
        self.pipeline = tuple(STAGES)[:tuple(STAGES).index(through.replace("-", "_")) + 1]
        if self.quiet:
            return
        resuming = restored is not None
        self.write("  INTENT HUNTER" + (" · RESUMING" if resuming else ""), "bold")
        target = apk.name
        if size is not None:
            if size >= 1_000_000:
                precision = 1 if size < 10_000_000 else 0
                target += f" ({size / 1_000_000:,.{precision}f} MB)"
            else:
                target += f" ({size:,} bytes)"
        self.write(f"  Target  {target}\n  Output  {out}\n  Model   {model or 'Not selected'}")
        if verified:
            self.console.print(self.line("passed", "APK integrity verified"))
        if resuming and restored:
            label = "stage 1" if restored == 1 else f"stages 1–{restored}"
            self.console.print(self.line("restored", f"Restored {label}"))
        if resuming and restored == len(self.pipeline):
            self.write("  Requested stages are already complete")

    def stage(self, name, status):
        if status == "running":
            self.active = Stage(name)
            self.next_log = 0
            if not self.quiet and not self.interactive:
                self.console.print(self.line(status, f"{self.label(name)} running"))
            self.start_live()
            return

        active = self.active
        self.stop_live()
        self.active = None
        if active is not None:
            name = active.name
        if self.quiet and status == "passed":
            return
        elapsed = monotonic() - active.started if active is not None else None
        self.console.print(self.line(status, self.label(name), elapsed))
        if active is not None:
            if status == "passed":
                details = [*active.metrics.values(), *active.details]
                if details:
                    self.write("        " + " · ".join(details))
            if active.review is not None:
                self.review_summary(active.review, status)

    def details(self, *messages):
        if self.active is not None:
            self.active.details.extend(messages)

    def review_summary(self, review, status):
        if status == "interrupted":
            self.write(f"        {review['cached'] + review['successful']:,}/{review['total']:,} "
                       "model windows completed")
            return
        self.write(f"        {units(review['graphs'], 'review graph', 'review graphs')} · "
                   f"{units(review['windows'], 'review window', 'review windows')}")
        if review["batches"]:
            self.write(f"        {review['processed']:,}/{review['batches']:,} model batches processed · "
                       f"{units(review['requests'], 'request submitted', 'requests submitted')}")
        else:
            self.write("        0 model batches · 0 requests submitted")
        if review["total"]:
            pending = review["total"] - review["cached"] - review["successful"]
            self.write(f"        Model windows {review['cached']:,} cached · "
                       f"{review['successful']:,} successful · {pending:,} pending "
                       f"({review['failed']:,} failed, {review['skipped']:,} skipped)")
        if status == "pending":
            self.write("        Status: incomplete review")
            if review["reason"]:
                self.write(f"        Reason: {review['reason']}", "yellow")

    def review_plan(self, graphs, jobs, planned, cached):
        if self.active is None:
            return
        skipped = sum(result["status"] == "pending" for job in jobs for result in job["results"].values())
        reason = next((result["diagnostic"] for job in jobs for result in job["results"].values()
                       if result["status"] == "pending"), None) if skipped else None
        eligible = planned + cached + skipped
        self.active.review = dict(graphs=graphs, windows=len(jobs), total=eligible, cached=cached,
                                  batches=0, successful=0, failed=0, skipped=skipped,
                                  requests=0, processed=0, reason=reason, started=None)
        if cached and not self.quiet:
            self.console.print(self.line("restored", f"Restored {cached:,}/{eligible:,} completed model windows"))

    def review_result(self, diagnostic, submitted):
        if self.active is None or self.active.review is None:
            return
        review = self.active.review
        result = "successful" if diagnostic is None else "failed" if submitted else "skipped"
        review[result] += 1
        if diagnostic and review["reason"] is None:
            review["reason"] = diagnostic

    def review_batch(self, processed, requests, total, reason):
        if self.active is None or self.active.review is None:
            return
        review = self.active.review
        if processed != review["processed"]:
            self.active.work = None
        review.update(processed=processed, requests=requests, batches=total)
        if reason is not None:
            self.active.work = None
            review["reason"] = reason
        if requests and review["started"] is None:
            review["started"] = monotonic()
        now = monotonic()
        if not (self.interactive or self.quiet or reason) and 0 < processed < total and now >= self.next_review_log:
            self.next_review_log = now + 15
            reading = self.reading(processed, total, self.review_eta(review, now))
            self.write(f"        Model batches processed{reading.plain} · {duration(now - self.active.started)}")

    def frame(self):
        active = self.active
        if active is None:
            return Text()
        now = monotonic()
        line = self.line("running", self.label(active.name), now - active.started)
        if not self.ascii:
            line = Text("  ") + self.spinner.render(now) + line[3:]
        rows = [line]
        work = active.work
        review = active.review
        if review is not None and review["batches"]:
            rows.extend(self.review_frame(review, now, work))
        elif work is not None:
            rows.append(Text(f"        {work.label}"))
            if work.total and work.done is not None and work.initial is not None:
                delta = work.done - work.initial
                eta = (now - work.started) * (work.total - work.done) / delta if 0 < delta and work.done < work.total else None
                rows.extend(self.bar(work.done, work.total, eta))
            elif work.done is not None:
                rows.append(Text(f"        {work.done:,}"))
        if active.name in self.pipeline:
            next_stage = self.pipeline.index(active.name) + 1
            if next_stage < len(self.pipeline):
                rows.append(self.line("waiting", self.label(self.pipeline[next_stage])))
            rows.append(Text(f"  Elapsed: {duration(now - self.started)}", style="dim"))
        return Group(*rows)

    def reading(self, done, total, eta):
        percent = 100 * done // total
        reading = Text(f"  {percent:>3}% ({done:,}/{total:,})")
        if eta is not None:
            reading.append(f" · ETA: ~{duration(eta)}", style="dim")
        return reading

    def bar(self, done, total, eta=None):
        reading = self.reading(done, total, eta)
        if self.ascii or self.console.width < 48:
            return [Text("      ") + reading]
        return [Columns([Text("       "), ProgressBar(total=total, completed=done, width=20,
                                                      complete_style="cyan", finished_style="cyan"),
                         reading], padding=0)]

    def review_frame(self, review, now, work):
        rows = [Text("        Model batches processed")]
        if work is not None and work.label.startswith("Submitting"):
            rows.append(Text(f"        {work.label}"))
        rows.extend(self.bar(review["processed"], review["batches"]))
        rows.append(Text(f"        {units(review['graphs'], 'review graph', 'review graphs')} · "
                         f"{units(review['requests'], 'request submitted', 'requests submitted')}"))
        outstanding = self.outstanding(review)
        detail = f"        Model windows: {review['cached']:,} cached · {review['successful']:,} successful"
        if review["failed"]:
            detail += f" · {review['failed']:,} failed"
        if review["skipped"]:
            detail += f" · {review['skipped']:,} skipped"
        if outstanding > 0:
            detail += f" · {outstanding:,} remaining"
        if (eta := self.review_eta(review, now)) is not None:
            detail += f" · ETA: ~{duration(eta)}"
        rows.append(Text(detail))
        return rows

    def outstanding(self, review):
        return review["total"] - review["cached"] - review["successful"] - review["failed"] - review["skipped"]

    def review_eta(self, review, now):
        done = review["successful"] + review["failed"]
        remaining = self.outstanding(review)
        if done and remaining > 0 and review["started"] is not None and not review["skipped"]:
            return (now - review["started"]) * remaining / done
        return None

    def update(self, label, count=None, total=None, *, force=False, final=False):
        active = self.active
        if active is None:
            return
        now = monotonic()
        old = active.work
        same = old is not None and old.label == label and old.total == total and (
            old.done is None or count is None or count >= old.done)
        if final and count is not None and label in METRICS:
            active.metrics[label] = units(count, *METRICS[label])
        if force or final or not same or now >= self.next_log:
            previous = old if same else None
            active.work = Work(label, count, total, previous.started if previous else now,
                               previous.initial if previous else count)
        if not self.quiet and self.verbose and (final or not same or
                                                not self.interactive and now >= self.next_log):
            detail = f" {count:,}" if count is not None else ""
            if total is not None:
                detail += f"/{total:,}"
            self.write(f"        {label}{detail}")
        if now >= self.next_log:
            self.next_log = now + (0.15 if self.interactive or not self.verbose else 10)

    def paused(self, apk, through):
        if self.out is None:
            return
        self.write(f"        Checkpoint saved to {self.out}")
        command = ["intent-hunter", str(apk), "--out", str(self.out)]
        if through != "report":
            command.extend(("--through", through))
        self.write(f"  Resume:\n    {join(command)}")

    def finish(self, result, partial):
        if self.out is None:
            return
        state = ("Paused" if result == 130 else "Partial analysis" if partial else
                 "Failed" if result else "Complete")
        self.write(f"  STATUS   {state}\n  OUTPUT   {self.out}\n  ELAPSED  {duration(monotonic() - self.started)}")


@contextmanager
def console(stream=None, *, plain=False, verbose=False, quiet=False):
    renderer = Renderer(stream, plain=plain, verbose=verbose, quiet=quiet)
    token = _current.set(renderer)
    try:
        yield
    finally:
        renderer.stop_live()
        _current.reset(token)


@contextmanager
def suspend():
    display = _current.get()
    if display is not None:
        display.stop_live()
    try:
        yield
    finally:
        if display is not None:
            display.start_live()


def enabled():
    return _current.get() is not None


def header(*args, **kwargs):
    if display := _current.get():
        display.header(*args, **kwargs)


def stage(name, status):
    if display := _current.get():
        display.stage(name, status)


def details(*messages):
    if display := _current.get():
        display.details(*messages)


def review_plan(*args):
    if display := _current.get():
        display.review_plan(*args)


def review_result(diagnostic, submitted):
    if display := _current.get():
        display.review_result(diagnostic, submitted)


def review_batch(processed, requests, total, *, reason=None):
    if display := _current.get():
        display.review_batch(processed, requests, total, reason)


def paused(apk, through):
    if display := _current.get():
        display.paused(apk, through)


def finish(result, *, partial=False):
    if display := _current.get():
        display.finish(result, partial)


def log(message):
    if display := _current.get():
        display.write(message)


def update(label, count=None, total=None, *, force=False, final=False):
    if display := _current.get():
        display.update(label, count, total, force=force, final=final)


def track(items, label):
    if not enabled():
        yield from items
        return
    total = len(items)
    update(label, 0, total, force=True, final=not total)
    for count, item in enumerate(items, start=1):
        yield item
        update(label, count, total, final=count == total)


@contextmanager
def waiting(label, status_path=None):
    display = _current.get()
    if display is None:
        yield
        return
    display.update(label, force=True)
    if status_path is None:
        yield
        return

    stopped = Event()

    def read_status():
        try:
            name, done, total = status_path.read_text(encoding="utf-8").split("\t")
            return name, int(done), None if total == "-" else int(total)
        except (OSError, ValueError):
            return None

    def watch():
        while not stopped.wait(0.2):
            if status := read_status():
                display.update(*status, force=True)

    worker = Thread(target=watch, daemon=True)
    worker.start()
    try:
        yield
    finally:
        stopped.set()
        worker.join()
        if status := read_status():
            display.update(*status, final=True)
