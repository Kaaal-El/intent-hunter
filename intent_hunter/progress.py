"""Render CLI stage logs and work progress on stderr."""

from contextlib import contextmanager
from contextvars import ContextVar
import shutil
from threading import Event, Lock, Thread
from time import monotonic


_current = ContextVar("intent_hunter_progress", default=None)


class Console:
    STAGES = (
        "intake", "manifest", "dex_index", "call_graph", "input_discovery",
        "value_flow", "local_review", "report",
    )

    def __init__(self, stream):
        self.stream = stream
        self.interactive = stream.isatty()
        self.interval = 0.2 if self.interactive else 5
        self.lock = Lock()
        self.active = False
        self.last_update = 0
        self.started = {}

    def clear(self):
        if self.active:
            self.stream.write("\r\033[K")
            self.stream.flush()
            self.active = False

    def write(self, line, overwrite=False):
        with self.lock:
            self.clear()
            if overwrite:
                width = shutil.get_terminal_size((80, 24)).columns
                self.stream.write(line[:max(1, width - 1)])
                self.active = True
            else:
                self.stream.write(line + "\n")
            self.stream.flush()

    def stage(self, name, status):
        label = name.replace("_", "-")
        position = self.STAGES.index(name) + 1 if name in self.STAGES else None
        prefix = f"[{position}/8] " if position else ""
        if status == "running":
            self.started[name] = monotonic()
            self.write(f"  > {prefix}{label}")
            return
        started = self.started.pop(name, None)
        elapsed = f" ({monotonic() - started:.1f}s)" if started is not None else ""
        outcome = {"passed": "done", "failed": "failed", "pending": "pending",
                   "interrupted": "stopped"}[status]
        icon = {"passed": "+", "failed": "!", "pending": "~", "interrupted": "!"}[status]
        self.write(f"  {icon} {prefix}{label} · {outcome}{elapsed}")

    def update(self, label, count=None, total=None, *, force=False, final=False, percentage=False):
        now = monotonic()
        if not (force or final) and now - self.last_update < self.interval:
            return
        self.last_update = now
        width = 20
        if total is None:
            position = (count if count is not None else int(now / self.interval)) % width
            bar = "-" * position + ">" + "-" * (width - position - 1)
            detail = "" if count is None else str(count)
        else:
            filled = min(width, count * width // total) if total else width
            bar = "=" * filled + "-" * (width - filled)
            detail = f"{count}/{total}"
        if percentage and total is not None:
            percent = min(100, 100 * count // total) if total else 100
            message = f"{percent:3d}%  {label}  ({detail})"
        else:
            message = f"{label}  {detail}".rstrip()
        self.write(f"    [{bar}] {message}".rstrip(), overwrite=self.interactive and not final)


@contextmanager
def console(stream):
    renderer = Console(stream)
    token = _current.set(renderer)
    try:
        yield
    finally:
        _current.reset(token)
        renderer.clear()


def enabled():
    return _current.get() is not None


def stage(name, status):
    if display := _current.get():
        display.stage(name, status)


def log(message):
    if display := _current.get():
        display.write(message)


def update(label, count=None, total=None, *, force=False, final=False, percentage=False):
    if display := _current.get():
        display.update(label, count, total, force=force, final=final, percentage=percentage)


def track(items, label):
    if not enabled():
        yield from items
        return
    total = len(items)
    if total:
        update(label, 0, total, force=True)
    for count, item in enumerate(items, start=1):
        yield item
        update(label, count, total, final=count == total)


@contextmanager
def waiting(label, status_path=None, *, count=None, total=None, percentage=False):
    display = _current.get()
    if display is None:
        yield
        return
    stopped = Event()
    started = monotonic()
    last_status = None

    def read_status():
        if status_path is None:
            return None
        try:
            line = status_path.read_text(encoding="utf-8")
            name, done, total = line.split("\t")
            return name, int(done), None if total == "-" else int(total)
        except (OSError, ValueError):
            return None

    def watch():
        nonlocal last_status
        while not stopped.wait(display.interval):
            last_status = read_status() or last_status
            seconds = int(monotonic() - started)
            if last_status:
                name, done, status_total = last_status
                display.update(f"{name} ({seconds}s elapsed)", done, status_total, force=True)
            else:
                display.update(f"{label} ({seconds}s elapsed)", count, total, force=True, percentage=percentage)

    display.update(label, count, total, force=True, percentage=percentage)
    worker = Thread(target=watch, daemon=True)
    worker.start()
    try:
        yield
    finally:
        stopped.set()
        worker.join()
        status = read_status() or last_status
        if status:
            display.update(*status, final=True)
