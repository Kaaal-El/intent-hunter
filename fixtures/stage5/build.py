"""Build the unsigned Stage 5 input discovery fixture."""

import argparse
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZipInfo


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-tools", type=Path, required=True)
    parser.add_argument("--android-jar", type=Path, required=True)
    args = parser.parse_args()
    source = Path(__file__).resolve().parent
    javac = Path(os.environ["JAVA_HOME"]) / "bin/javac"
    with TemporaryDirectory() as temporary:
        work = Path(temporary)
        apk = work / "inputs.apk"
        subprocess.run([
            args.build_tools / "aapt2", "link", "-I", args.android_jar,
            "--manifest", source / "AndroidManifest.xml", "-o", apk,
        ], check=True)
        subprocess.run([
            javac, "--release", "8", "-Xlint:-options", "-g:none", "-cp", args.android_jar,
            "-d", work, source / "InputActivity.java",
        ], check=True)
        subprocess.run([
            args.build_tools / "d8", "--min-api", "26", "--lib", args.android_jar,
            "--output", work, *sorted(work.rglob("*.class")),
        ], check=True)
        with ZipFile(apk, "a") as archive:
            archive.writestr(ZipInfo("classes.dex"), (work / "classes.dex").read_bytes())
        (source / apk.name).write_bytes(apk.read_bytes())


if __name__ == "__main__":
    main()
