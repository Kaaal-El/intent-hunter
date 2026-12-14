#!/bin/bash
set -euo pipefail

if [[ ${1:-} == --help ]]; then
    printf '%s\n' \
        'Usage: ./install.command' \
        'Install the prerequisites for Intent Hunter on macOS or Linux.' \
        'Set INTENT_HUNTER_INSTALL_DIR to change the default ~/.local/share/intent-hunter.'
    exit 0
fi

die() {
    printf 'Installation failed. %s\n' "$*" >&2
    exit 1
}

download() {
    command -v curl >/dev/null 2>&1 || die 'Install curl to download missing dependencies.'
    curl --fail --location --silent --show-error --retry 2 --connect-timeout 15 \
        --proto '=https' --proto-redir '=https' --output "$2" "$1"
}

verify_sha256() {
    "$python" -I - "$1" "$2" <<'PY'
import hashlib
import sys

digest = hashlib.sha256()
with open(sys.argv[1], "rb") as stream:
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(chunk)
if digest.hexdigest() != sys.argv[2]:
    raise SystemExit(f"SHA-256 verification failed for {sys.argv[1]}")
PY
}

is_jdk() {
    local version
    [[ -n "$1" && -x "$1/bin/java" && -x "$1/bin/javac" ]] || return 1
    version=$("$1/bin/javac" -version 2>/dev/null) || return 1
    [[ "$version" =~ ^javac\ ([0-9]+) ]] && (( BASH_REMATCH[1] >= 17 ))
}

[[ $# == 0 ]] || die 'Run ./install.command --help for usage.'
case "$(uname -s):$(uname -m)" in
    Darwin:arm64)
        java_platform=mac; java_arch=aarch64; sdk_platform=mac_arm64
        sdk_sha256=835b62a26162b229b441d1f6d4680383815a270809eb33522c0d480fa5002c4e ;;
    Darwin:x86_64)
        java_platform=mac; java_arch=x64; sdk_platform=mac_x86_64
        sdk_sha256=c5a6378ab5cf7e0d5701921405115befff13e9ff7417fb588389338f8bd050f3 ;;
    Linux:x86_64|Linux:aarch64|Linux:arm64)
        java_platform=linux; java_arch=x64; sdk_platform=linux
        [[ $(uname -m) == x86_64 ]] || java_arch=aarch64
        sdk_sha256=4e4c464f145a7512b57d088ac6c278c03c9eea610886b35a5e0804e74eedf583 ;;
    *) die 'Use macOS or glibc-based Linux on x86-64 or ARM64.' ;;
esac

install_dir=${INTENT_HUNTER_INSTALL_DIR:-"$HOME/.local/share/intent-hunter"}
mkdir -p -- "$install_dir"
install_dir=$(cd -- "$install_dir" && pwd -P)
work=$(mktemp -d "$install_dir/.install.XXXXXX")
trap 'rm -rf -- "$work" || true' EXIT

uv="$install_dir/uv/uv"
if [[ ! -x "$uv" ]]; then
    uv=$(command -v uv || true)
fi
if [[ -z "$uv" ]]; then
    printf '%s\n' 'Installing the Python package manager.'
    download https://astral.sh/uv/install.sh "$work/uv-install.sh"
    UV_UNMANAGED_INSTALL="$install_dir/uv" /bin/sh "$work/uv-install.sh"
    uv="$install_dir/uv/uv"
fi

bootstrap="$install_dir/bootstrap"
python="$bootstrap/bin/python"
if [[ ! -x "$python" ]]; then
    "$uv" venv --python '>=3.9' "$bootstrap"
fi

pipx_path="$bootstrap/bin/pipx"
if [[ ! -x "$pipx_path" ]]; then
    pipx_path=$(command -v pipx || true)
fi
if [[ -z "$pipx_path" ]]; then
    printf '%s\n' 'Installing pipx.'
    "$uv" pip install --python "$python" pipx
    pipx_path="$bootstrap/bin/pipx"
fi

jdk="$install_dir/jdk"
if ! is_jdk "$jdk"; then
    jdk=${JAVA_HOME:-}
fi
if ! is_jdk "$jdk" && [[ "$java_platform" == mac ]]; then
    jdk=$(/usr/libexec/java_home -F -v '17+' 2>/dev/null || true)
fi
if ! is_jdk "$jdk"; then
    jdk=$("$python" -I -c 'import pathlib, shutil; path = shutil.which("javac"); print(pathlib.Path(path).resolve().parents[1] if path else "")')
fi
if ! is_jdk "$jdk"; then
    printf '%s\n' 'Installing Eclipse Temurin JDK 17.'
    api="https://api.adoptium.net/v3/assets/latest/17/hotspot?architecture=$java_arch&image_type=jdk&os=$java_platform&vendor=eclipse"
    download "$api" "$work/jdk.json"
    package=$("$python" -I -c 'import json, sys; package = json.load(sys.stdin)[0]["binary"]["package"]; print(package["link"], package["checksum"])' < "$work/jdk.json")
    read -r jdk_url jdk_sha256 <<< "$package"
    download "$jdk_url" "$work/jdk.tar.gz"
    verify_sha256 "$work/jdk.tar.gz" "$jdk_sha256"
    mkdir -- "$work/jdk"
    tar -xf "$work/jdk.tar.gz" -C "$work/jdk" --strip-components 1
    unpacked_jdk="$work/jdk"
    if [[ "$java_platform" == mac ]]; then
        unpacked_jdk="$unpacked_jdk/Contents/Home"
    fi
    is_jdk "$unpacked_jdk" || die 'The downloaded JDK did not start.'
    jdk="$install_dir/jdk"
    [[ ! -e "$jdk" ]] || die "The JDK directory is unusable. Move it aside and rerun. $jdk"
    mv -- "$unpacked_jdk" "$jdk"
fi
export JAVA_HOME="$jdk"

sdk_build=15859902
sdk_tools="$install_dir/android/cmdline-tools/$sdk_build"
apkanalyzer="$sdk_tools/bin/apkanalyzer"
if [[ ! -x "$apkanalyzer" ]]; then
    apkanalyzer=$("$python" -I - <<'PY'
import os
from pathlib import Path
import shutil

executable = shutil.which("apkanalyzer")
if executable:
    print(Path(executable).resolve())
else:
    roots = [Path(os.environ[key]) for key in ("ANDROID_HOME", "ANDROID_SDK_ROOT") if os.environ.get(key)]
    roots.extend((Path.home() / "Library/Android/sdk", Path.home() / "Android/Sdk"))
    for root in roots:
        tools = root / "cmdline-tools"
        candidates = [tools / "latest/bin/apkanalyzer", *sorted(tools.glob("*/bin/apkanalyzer"), reverse=True)]
        match = next((path for path in candidates if path.is_file() and os.access(path, os.X_OK)), None)
        if match:
            print(match.resolve())
            break
PY
)
fi
if [[ -z "$apkanalyzer" ]]; then
    printf '%s\n' 'Installing Android SDK Command-Line Tools.'
    download "https://dl.google.com/android/repository/commandlinetools-$sdk_platform-${sdk_build}_latest.zip" "$work/android.zip"
    verify_sha256 "$work/android.zip" "$sdk_sha256"
    "$python" -I -m zipfile -e "$work/android.zip" "$work/android"
    chmod +x "$work/android/cmdline-tools/bin/"*
    mkdir -p -- "$(dirname -- "$sdk_tools")"
    [[ ! -e "$sdk_tools" ]] || die "The Android tools directory is unusable. Move it aside and rerun. $sdk_tools"
    mv -- "$work/android/cmdline-tools" "$sdk_tools"
    apkanalyzer="$sdk_tools/bin/apkanalyzer"
fi

jadx_version=1.5.7
jadx_dir="$install_dir/jadx-$jadx_version"
jadx_jar="$jadx_dir/lib/jadx-$jadx_version-all.jar"
if [[ ! -f "$jadx_jar" ]]; then
    jadx_jar=$("$python" -I - <<'PY'
import os
from pathlib import Path
import shutil

configured = os.environ.get("JADX_JAR")
executable = shutil.which("jadx")
if configured and Path(configured).is_file():
    print(Path(configured).resolve())
elif executable:
    base = Path(executable).resolve().parent.parent
    for directory in (base / "lib", base / "libexec/lib"):
        jars = sorted(directory.glob("jadx-*-all.jar"))
        if jars:
            print(jars[-1].resolve())
            break
PY
)
fi
if [[ -z "$jadx_jar" ]]; then
    printf '%s\n' 'Installing JADX.'
    download "https://github.com/skylot/jadx/releases/download/v$jadx_version/jadx-$jadx_version.zip" "$work/jadx.zip"
    verify_sha256 "$work/jadx.zip" 1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3
    "$python" -I -m zipfile -e "$work/jadx.zip" "$work/jadx"
    [[ -f "$work/jadx/lib/jadx-$jadx_version-all.jar" ]] || die 'The JADX archive is missing its JAR.'
    [[ ! -e "$jadx_dir" ]] || die "The JADX directory is unusable. Move it aside and rerun. $jadx_dir"
    mv -- "$work/jadx" "$jadx_dir"
    jadx_jar="$jadx_dir/lib/jadx-$jadx_version-all.jar"
fi

printf '%s\n' 'Checking the installed tools.'
"$pipx_path" --version
"$apkanalyzer" --help >/dev/null 2>"$work/apkanalyzer.log" || {
    cat "$work/apkanalyzer.log" >&2
    die "apkanalyzer could not start. $apkanalyzer"
}
"$jdk/bin/java" -cp "$jadx_jar" jadx.cli.JadxCLI --version

"$python" -I - "$jdk" "$jadx_jar" "$apkanalyzer" "$pipx_path" > "$work/toolchain.sh" <<'PY'
from pathlib import Path
from shlex import quote
import sys

jdk, jadx, apkanalyzer, pipx = map(Path, sys.argv[1:])
print(f"export JAVA_HOME={quote(str(jdk))}")
print(f"export JADX_JAR={quote(str(jadx))}")
paths = ":".join(str(path) for path in (pipx.parent, apkanalyzer.parent, jdk / "bin"))
print(f'export PATH={quote(paths)}:"$PATH"')
print('export PATH="$(pipx environment --value PIPX_BIN_DIR):$PATH"')
PY
mv -f -- "$work/toolchain.sh" "$install_dir/toolchain.sh"
printf '\nRequirements ready. Run these commands from the repository root.\n. %q\npipx install .\n' "$install_dir/toolchain.sh"
