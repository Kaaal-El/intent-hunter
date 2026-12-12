import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from intent_hunter.components import ManifestError, find_apkanalyzer


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "stage2"
APK = FIXTURES / "legacy.apk"
PACKAGE = "org.intenthunter.components"


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


class ComponentAcceptance(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-B", "-m", "intent_hunter", *args],
            cwd=ROOT, capture_output=True, text=True,
        )

    def test_pipeline_and_standalone_agents(self):
        try:
            tool = find_apkanalyzer()
        except (ManifestError, OSError) as error:
            self.skipTest(str(error))
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            out = root / "run"
            result = self.run_cli("run", APK, "--out", out, "--apkanalyzer", tool, "--through", "manifest")
            self.assertEqual(result.returncode, 0, result.stderr)
            report = read_json(out / "component-inventory.json")
            record = read_json(out / "run.json")
            digest = hashlib.sha256(APK.read_bytes()).hexdigest()
            self.assertEqual(report.pop("apk_sha256"), digest)
            self.assertEqual(record["apk"]["sha256"], digest)
            self.assertEqual(record["stages"]["intake"], "passed")
            self.assertEqual(record["stages"]["manifest"], "passed")
            self.assertEqual(record["stages"]["dex_index"], "pending")
            self.assertTrue(record["tools"]["apkanalyzer"])
            self.assertEqual(record["diagnostics"], [])
            self.assertEqual(report["package"], PACKAGE)
            self.assertEqual(report["target_sdk"], 16)
            self.assertEqual(report["warnings"], [])
            items = {item["name"].split(".")[-1]: item for item in report["components"]}
            expected = {
                "Private": ("activity", "false", False, True, f"{PACKAGE}.APP"),
                "Disabled": ("activity", "true", True, False, f"{PACKAGE}.APP"),
                "Protected": ("activity", None, True, True, f"{PACKAGE}.START"),
                "Alias": ("activity-alias", "true", True, True, None),
                "ProtectedAlias": ("activity-alias", None, False, True, f"{PACKAGE}.START"),
                "Service": ("service", None, False, True, f"{PACKAGE}.APP"),
                "Receiver": ("receiver", None, True, True, f"{PACKAGE}.APP"),
                "Provider": ("provider", None, True, True, f"{PACKAGE}.APP"),
            }
            self.assertEqual(set(items), set(expected))
            for name, fields in expected.items():
                with self.subTest(component=name):
                    item = items[name]
                    self.assertEqual(item["warnings"], [])
                    self.assertEqual((
                        item["type"], item["declared_exported"], item["effective_exported"],
                        item["effective_enabled"], item["permissions"]["effective"]["permission"],
                    ), fields)
            self.assertEqual(items["Provider"]["permissions"]["effective"]["readPermission"],
                             f"{PACKAGE}.READ")
            self.assertEqual(items["Provider"]["permissions"]["effective"]["writePermission"],
                             f"{PACKAGE}.APP")
            self.assertEqual(items["Provider"]["permissions"]["path_permissions"][0]["attributes"], {
                "android:pathPrefix": "/records",
                "android:writePermission": f"{PACKAGE}.WRITE_RECORDS",
            })
            self.assertEqual(items["Alias"]["alias_target"], f"{PACKAGE}.Protected")
            self.assertEqual(items["ProtectedAlias"]["alias_target"], f"{PACKAGE}.Protected")
            self.assertEqual(items["Protected"]["intent_filters"][0]["children"][-1], {
                "tag": "data",
                "attributes": {"android:scheme": "https", "android:host": "example.test"},
                "children": [],
            })
            manifest_out = root / "manifest"
            result = self.run_cli("manifest", APK, "--out", manifest_out, "--apkanalyzer", tool)
            self.assertEqual(result.returncode, 0, result.stderr)
            xml = manifest_out / "AndroidManifest.xml"
            self.assertEqual(xml.read_bytes(), (out / xml.name).read_bytes())
            self.assertFalse((manifest_out / "component-inventory.json").exists())
            components_out = root / "components"
            result = self.run_cli("components", xml, "--out", components_out)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(read_json(components_out / "component-inventory.json"), report)

    def test_modern_and_ambiguous_declarations(self):
        with TemporaryDirectory() as temporary:
            out = Path(temporary) / "out"
            result = self.run_cli("components", FIXTURES / "ambiguous.xml", "--out", out)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = read_json(out / "component-inventory.json")
            self.assertEqual(report["target_sdk"], 34)
            self.assertEqual([
                (item["effective_exported"], item["effective_enabled"], item["warnings"])
                for item in report["components"]
            ], [
                (None, False, ["missing_explicit_exported"]),
                (None, False, ["unresolved_exported"]),
                (True, False, ["alias_target_not_previously_declared"]),
                (False, False, []),
            ])

    def test_extraction_failure_blocks_downstream(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            out = root / "out"
            result = self.run_cli("run", APK, "--out", out, "--apkanalyzer", root / "missing")
            self.assertEqual(result.returncode, 1, result.stderr)
            record = read_json(out / "run.json")
            self.assertEqual(record["stages"]["intake"], "passed")
            self.assertEqual(record["stages"]["manifest"], "failed")
            self.assertEqual(record["stages"]["dex_index"], "blocked")
            self.assertEqual(record["diagnostics"][0]["code"], "apkanalyzer_io")
            self.assertEqual({path.name for path in out.iterdir()}, {
                "apk-inventory.json", "run.json",
            })
