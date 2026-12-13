"""Extract and inventory Android manifest declarations."""

from collections import Counter
import os
from pathlib import Path
import shutil
import subprocess
from xml.etree import ElementTree as ET

from . import progress


ANDROID = "{http://schemas.android.com/apk/res/android}"
COMPONENT_TYPES = {"activity", "activity-alias", "service", "receiver", "provider"}
ACTIVITY_TYPES = {"activity", "activity-alias"}


class ManifestError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def find_apkanalyzer():
    executable = shutil.which("apkanalyzer")
    if executable:
        return Path(executable)
    roots = [Path(os.environ[key]) for key in ("ANDROID_HOME", "ANDROID_SDK_ROOT")
             if os.environ.get(key)]
    if not roots:
        roots.append(Path.home() / "Library/Android/sdk")
    for root in roots:
        tools = root / "cmdline-tools"
        candidates = [tools / "latest/bin/apkanalyzer"]
        candidates.extend(sorted(tools.glob("*/bin/apkanalyzer"), reverse=True))
        for candidate in candidates:
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return candidate
    raise ManifestError("missing_apkanalyzer",
                        "Install Android SDK Command-Line Tools or pass --apkanalyzer")


def extract(apk, executable):
    try:
        with progress.waiting("Decoding Android manifest"):
            result = subprocess.run(
                [str(executable.resolve()), "manifest", "print", str(apk.resolve())],
                capture_output=True, timeout=120, check=True,
            )
    except subprocess.CalledProcessError as error:
        detail = error.stderr.decode("utf-8", errors="replace").strip()
        raise ManifestError("apkanalyzer_failed", detail or str(error)) from error
    except subprocess.TimeoutExpired as error:
        raise ManifestError("apkanalyzer_timeout", "apkanalyzer exceeded 120 seconds") from error
    except OSError as error:
        raise ManifestError("apkanalyzer_io", str(error)) from error
    return result.stdout


def tool_version(executable):
    metadata = executable.resolve().parent.parent / "source.properties"
    try:
        for line in metadata.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            if key.strip() == "Pkg.Revision" and value.strip():
                return value.strip()
    except (OSError, UnicodeError):
        pass
    return "unknown"


def parse_manifest(xml):
    try:
        source = xml.decode("utf-8-sig")
        if "<!DOCTYPE" in source:
            raise ManifestError("invalid_manifest_xml", "Manifest XML cannot contain a DOCTYPE")
        root = ET.fromstring(source)
    except (ET.ParseError, UnicodeError) as error:
        raise ManifestError("invalid_manifest_xml", str(error)) from error
    if root.tag != "manifest" or not root.get("package"):
        raise ManifestError("invalid_manifest_xml", "Expected a manifest with a package name")
    return root


def class_name(package, name):
    if not name or name.startswith(("@", "?")):
        return None
    if name.startswith("."):
        return package + name
    if "." not in name:
        return f"{package}.{name}"
    return name


def boolean(raw, default):
    if raw is None:
        return default
    return {"true": True, "false": False, "1": True, "0": False,
            "0xffffffff": True, "0x0": False}.get(raw)


def export_status(kind, raw, filters, target_sdk, warnings):
    if raw is not None:
        exported = boolean(raw, None)
        if exported is None:
            warnings.append("unresolved_exported")
        return exported
    if kind == "provider":
        return None if target_sdk is None else target_sdk < 17
    if not filters:
        return False
    if target_sdk is None or target_sdk >= 31:
        warnings.append("missing_explicit_exported")
        return None
    return True


def xml_element(element):
    return {
        "tag": element.tag,
        "attributes": {
            key.replace(ANDROID, "android:", 1) if key.startswith(ANDROID) else key: value
            for key, value in element.attrib.items()
        },
        "children": [xml_element(child) for child in element],
    }


def permissions(kind, element, application):
    declared = {
        name: element.get(ANDROID + name)
        for name in ("permission", "readPermission", "writePermission")
        if kind == "provider" or name == "permission"
    }
    general = declared["permission"]
    if general is None and kind != "activity-alias":
        general = application.get(ANDROID + "permission")
    effective = {"permission": general or None}
    if kind == "provider":
        for name in ("readPermission", "writePermission"):
            effective[name] = (declared[name] if declared[name] is not None else general) or None
    result = {"declared": declared, "effective": effective}
    if kind == "provider":
        result["path_permissions"] = [
            xml_element(rule) for rule in element.findall("path-permission")
        ]
    return result


def component_key(kind, name):
    return ("activity" if kind == "activity-alias" else kind, name)


def activity_exclusion(component, inventory_warnings):
    warnings = component["warnings"]
    if component["name"] is None:
        return "activity name could not be resolved"
    if "multiple_applications" in inventory_warnings or "duplicate_component_name" in warnings:
        return "activity declaration is ambiguous"
    if "alias_target_not_previously_declared" in warnings or "ambiguous_alias_target" in warnings:
        return "alias target is missing or ambiguous"
    if component["effective_exported"] is not True:
        return ("activity is not exported" if component["effective_exported"] is False
                else "activity export status could not be resolved")
    if component["effective_enabled"] is not True:
        return ("activity or application is disabled" if component["effective_enabled"] is False
                else "activity or application enabled state could not be resolved")
    if "unresolved_permission" in warnings:
        return "activity launch permission could not be resolved"
    permission = component["permissions"]["effective"]["permission"]
    if permission:
        return f"activity requires launch permission {permission}"
    return None


def inventory(root):
    package = root.get("package")
    sdk_elements = root.findall("uses-sdk")
    applications = root.findall("application")
    warnings = []
    sdk = sdk_elements[0] if sdk_elements else ET.Element("uses-sdk")
    target_raw = sdk.get(ANDROID + "targetSdkVersion")
    minimum_raw = sdk.get(ANDROID + "minSdkVersion")
    target_value = target_raw if target_raw is not None else minimum_raw
    target_sdk = 1
    if target_value is not None:
        try:
            target_sdk = int(target_value)
            if target_sdk < 1:
                raise ValueError
        except ValueError:
            target_sdk = None
    if len(sdk_elements) > 1:
        warnings.append("multiple_uses_sdk")
        target_sdk = None
    if target_sdk is None:
        warnings.append("unresolved_target_sdk")
    if len(applications) != 1:
        warnings.append("missing_application" if not applications else "multiple_applications")
    components = []
    total = sum(len(application) for application in applications)
    scanned = 0
    progress.update("Scanning manifest declarations", 0, total, force=True)
    for application in applications:
        app_enabled = application.get(ANDROID + "enabled")
        if boolean(app_enabled, True) is None:
            warnings.append("unresolved_application_enabled")
        activities = set()
        for element in application:
            progress.update("Scanning manifest declarations", scanned, total)
            scanned += 1
            kind = element.tag
            if kind not in COMPONENT_TYPES:
                continue
            name = class_name(package, element.get(ANDROID + "name"))
            declared_target = (
                element.get(ANDROID + "targetActivity") if kind == "activity-alias" else None
            )
            target = class_name(package, declared_target)
            flags = []
            filters = [xml_element(item) for item in element.findall("intent-filter")]
            exported = element.get(ANDROID + "exported")
            enabled = element.get(ANDROID + "enabled")
            switches = (boolean(app_enabled, True), boolean(enabled, True))
            if name is None:
                flags.append("unresolved_component_name")
            if switches[1] is None:
                flags.append("unresolved_enabled")
            if False in switches:
                effective_enabled = False
            else:
                effective_enabled = None if None in switches else True
            if kind == "activity" and name is not None:
                activities.add(name)
            if kind == "activity-alias" and target not in activities:
                flags.append("alias_target_not_previously_declared")
            component_permissions = permissions(kind, element, application)
            if any(value and value.startswith(("@", "?"))
                   for value in component_permissions["effective"].values()):
                flags.append("unresolved_permission")
            components.append({
                "type": kind,
                "name": name,
                "declared_name": element.get(ANDROID + "name"),
                "declared_alias_target": declared_target,
                "alias_target": target,
                "declared_exported": exported,
                "effective_exported": export_status(kind, exported, filters, target_sdk, flags),
                "declared_enabled": enabled,
                "application_enabled": app_enabled,
                "effective_enabled": effective_enabled,
                "permissions": component_permissions,
                "intent_filters": filters,
                "warnings": flags,
            })
    progress.update("Scanning manifest declarations", scanned, total, final=True)
    counts = Counter(component_key(item["type"], item["name"]) for item in components
                     if item["name"] is not None)
    for component in components:
        if counts[component_key(component["type"], component["name"])] > 1:
            component["warnings"].append("duplicate_component_name")
        target = component["alias_target"]
        if target is not None and counts["activity", target] > 1:
            component["warnings"].append("ambiguous_alias_target")
        if component["type"] in ACTIVITY_TYPES:
            component["activity_exclusion"] = activity_exclusion(component, warnings)
    return {
        "schema_version": 1,
        "package": package,
        "declared_target_sdk": target_raw,
        "declared_min_sdk": minimum_raw,
        "target_sdk": target_sdk,
        "components": components,
        "warnings": warnings,
    }
