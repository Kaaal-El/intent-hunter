"""Build unsigned Stage 1 APK fixtures with the Android SDK."""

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
    javac = Path(os.environ["JAVA_HOME"]) / "bin" / "javac"

    def link(manifest, output):
        subprocess.run([
            args.build_tools / "aapt2", "link", "-I", args.android_jar,
            "--manifest", manifest, "-o", output,
        ], check=True)

    with TemporaryDirectory() as temporary:
        work = Path(temporary)
        manifest = source / "AndroidManifest.xml"
        base = work / "multidex.apk"
        link(manifest, base)
        with ZipFile(base, "a") as apk:
            for index, name in enumerate(("First", "Second"), start=1):
                output = work / name
                output.mkdir()
                subprocess.run([
                    javac, "--release", "8", "-Xlint:-options", "-g:none", "-d", output,
                    source / f"{name}.java",
                ], check=True)
                subprocess.run([
                    args.build_tools / "d8", "--min-api", "21", "--output", output,
                    output / "org" / "intenthunter" / "fixture" / f"{name}.class",
                ], check=True)
                dex_name = "classes.dex" if index == 1 else f"classes{index}.dex"
                apk.writestr(ZipInfo(dex_name), (output / "classes.dex").read_bytes())

        split_manifest = work / "AndroidManifest.xml"
        split_manifest.write_text(
            manifest.read_text(encoding="utf-8").replace(
                '<manifest ', '<manifest split="fixture_feature" ', 1
            ),
            encoding="utf-8",
        )
        split = work / "split.apk"
        link(split_manifest, split)
        for apk in (base, split):
            (source / apk.name).write_bytes(apk.read_bytes())


if __name__ == "__main__":
    main()
