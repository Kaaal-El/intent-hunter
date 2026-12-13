"""Run the JVM agents for DEX indexing, dispatch, and value analysis."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import NamedTemporaryFile

from . import components, progress


JVM_TIMEOUT = None


CALLBACKS = (
    "<init>()V",
    "onCreate(Landroid/os/Bundle;)V",
    "onCreate(Landroid/os/Bundle;Landroid/os/PersistableBundle;)V",
    "onStart()V",
    "onRestart()V",
    "onRestoreInstanceState(Landroid/os/Bundle;)V",
    "onRestoreInstanceState(Landroid/os/Bundle;Landroid/os/PersistableBundle;)V",
    "onPostCreate(Landroid/os/Bundle;)V",
    "onPostCreate(Landroid/os/Bundle;Landroid/os/PersistableBundle;)V",
    "onResume()V",
    "onPostResume()V",
    "onPause()V",
    "onSaveInstanceState(Landroid/os/Bundle;)V",
    "onSaveInstanceState(Landroid/os/Bundle;Landroid/os/PersistableBundle;)V",
    "onStop()V",
    "onDestroy()V",
    "onNewIntent(Landroid/content/Intent;)V",
    "onNewIntent(Landroid/content/Intent;Landroid/app/ComponentCaller;)V",
    "onActivityResult(IILandroid/content/Intent;)V",
    "onActivityResult(IILandroid/content/Intent;Landroid/app/ComponentCaller;)V",
    "onActivityReenter(ILandroid/content/Intent;)V",
    "onRequestPermissionsResult(I[Ljava/lang/String;[I)V",
    "onConfigurationChanged(Landroid/content/res/Configuration;)V",
    "onContentChanged()V",
    "onWindowFocusChanged(Z)V",
    "onAttachedToWindow()V",
    "onDetachedFromWindow()V",
    "onUserLeaveHint()V",
)
TYPE = r"\[*(?:[ZBCSIJFD]|L[^.;\[()\s]+;)"
METHOD_SIGNATURE = re.compile(rf"(?:<init>\(\)V|[^\s.;\[()/<>]+\((?:{TYPE})*\)(?:V|{TYPE}))")


class DexError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def callback(value):
    if not METHOD_SIGNATURE.fullmatch(value):
        raise argparse.ArgumentTypeError("expected a callback such as onCreate(Landroid/os/Bundle;)V")
    return value


def runtime(explicit_jar):
    jar = explicit_jar or os.environ.get("JADX_JAR")
    if not jar and (jadx := shutil.which("jadx")):
        base = Path(jadx).resolve().parent.parent
        for lib in (base / "lib", base / "libexec/lib"):
            jars = sorted(lib.glob("jadx-*-all.jar"))
            if jars:
                jar = jars[-1]
                break
    if not jar or not Path(jar).is_file():
        raise DexError("missing_jadx", "Install the JADX distribution or pass --jadx-jar")
    java_home = os.environ.get("JAVA_HOME")
    java = shutil.which(str(Path(java_home) / "bin/java")) if java_home else shutil.which("java")
    if not java:
        raise DexError("missing_java", "Set JAVA_HOME to JDK 17 or later")
    return [java, "-cp", str(Path(jar).resolve()), str(Path(__file__).with_name("DexStage.java").resolve())]


def invoke(runtime_command, *args, status_path=None, timeout=JVM_TIMEOUT):
    env = None if status_path is None else {**os.environ, "INTENT_HUNTER_JVM_PROGRESS": str(status_path)}
    try:
        with progress.waiting(f"JADX · {args[0]}", status_path):
            result = subprocess.run(
                [*runtime_command, *args], capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=timeout, check=True, env=env,
            )
    except subprocess.CalledProcessError as error:
        detail = error.stderr.strip() or error.stdout.strip() or str(error)
        raise DexError("jvm_agent_failed", detail) from error
    except subprocess.TimeoutExpired as error:
        limit = f"{timeout} seconds" if timeout is not None else "configured timeout"
        raise DexError("jvm_agent_timeout", f"JVM agent exceeded {limit}") from error
    except OSError as error:
        raise DexError("jvm_agent_io", str(error)) from error
    return result.stdout.strip()


def versions(runtime_command, timeout=JVM_TIMEOUT):
    values = invoke(runtime_command, "version", timeout=timeout).splitlines()
    if len(values) != 2 or not all(values):
        raise DexError("jvm_version", "Could not read JADX and JDK versions")
    return dict(zip(("jadx", "java"), values))


def write_artifact(runtime_command, agent, output, *inputs, callbacks=(), timeout=JVM_TIMEOUT):
    temporary = output.with_suffix(".tmp")
    try:
        if progress.enabled():
            with NamedTemporaryFile(dir=output.parent, prefix=".progress-", delete=False) as status:
                status_path = Path(status.name).resolve()
            try:
                invoke(runtime_command, agent, *inputs, temporary, *callbacks,
                       status_path=status_path, timeout=timeout)
            finally:
                status_path.unlink(missing_ok=True)
        else:
            invoke(runtime_command, agent, *inputs, temporary, *callbacks, timeout=timeout)
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)


def write_activity_roots(runtime_command, output, index, inventory_path, *, callbacks, timeout):
    try:
        with inventory_path.open(encoding="utf-8") as stream:
            inventory = json.load(stream)
        activities = [row for row in inventory["components"] if row["type"] in components.ACTIVITY_TYPES]
        legacy = any("activity_exclusion" not in row for row in activities)
        if legacy:
            for row in activities:
                row["activity_exclusion"] = components.activity_exclusion(row, inventory["warnings"])
    except (KeyError, TypeError, ValueError) as error:
        raise DexError("invalid_component_inventory", f"Invalid component inventory: {error}") from error
    if not legacy:
        write_artifact(runtime_command, "roots", output, index, inventory_path, callbacks=callbacks, timeout=timeout)
        return
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=output.parent) as stream:
        json.dump(inventory, stream)
        stream.flush()
        write_artifact(runtime_command, "roots", output, index, Path(stream.name), callbacks=callbacks, timeout=timeout)
