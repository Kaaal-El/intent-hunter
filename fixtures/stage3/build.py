"""Build the unsigned Stage 3 fixture with two DEX members."""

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
        apk = work / "multidex.apk"
        subprocess.run([
            args.build_tools / "aapt2", "link", "-I", args.android_jar,
            "--manifest", source / "AndroidManifest.xml", "-o", apk,
        ], check=True)
        subprocess.run([
            javac, "--release", "8", "-Xlint:-options", "-g:none", "-cp", args.android_jar,
            "-d", work, source / "ExampleActivity.java", source / "ExampleHelper.java",
        ], check=True)
        package = work / "org/intenthunter/lifecycle"
        groups = (
            ("classes.dex", ["ExampleActivity.class", "BaseActivity.class"]),
            ("classes2.dex", ["ExampleHelper.class"]),
        )
        with ZipFile(apk, "a") as archive:
            for index, (name, members) in enumerate(groups):
                dex = work / str(index)
                dex.mkdir()
                subprocess.run([
                    args.build_tools / "d8", "--min-api", "21", "--lib", args.android_jar,
                    "--output", dex, *(package / member for member in members),
                ], check=True)
                archive.writestr(ZipInfo(name), (dex / "classes.dex").read_bytes())
        (source / apk.name).write_bytes(apk.read_bytes())


if __name__ == "__main__":
    main()
