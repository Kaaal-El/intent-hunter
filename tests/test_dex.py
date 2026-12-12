import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

from intent_hunter import components, dex


ROOT = Path(__file__).resolve().parents[1]
APK = ROOT / "fixtures/stage3/multidex.apk"
PACKAGE = "org.intenthunter.lifecycle"
DESCRIPTOR = "Lorg/intenthunter/lifecycle/"
CREATE = "onCreate(Landroid/os/Bundle;)V"


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


class DexAcceptance(unittest.TestCase):
    def setUp(self):
        try:
            dex.runtime(None)
            components.find_apkanalyzer()
        except (dex.DexError, components.ManifestError) as error:
            self.skipTest(str(error))

    def cli(self, *args, expected_code=0):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "intent_hunter", *args],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, expected_code, result.stderr)
        return result

    def test_multidex_index_and_activity_roots(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            out = root / "run"
            self.cli("run", APK, "--out", out, "--through", "dex-index",
                     "--callback", CREATE, "--callback", "onResume()V")
            run = read_json(out / "run.json")
            self.assertEqual(run["stages"]["dex_index"], "passed")
            self.assertEqual(run["stages"]["call_graph"], "pending")
            self.assertTrue(run["tools"]["jadx"])
            self.assertTrue(run["tools"]["java"])

            index = read_json(out / "dex-index.json")
            roots = read_json(out / "activity-roots.json")
            self.assertEqual(index["apk_sha256"], run["apk"]["sha256"])
            self.assertEqual(roots["apk_sha256"], index["apk_sha256"])
            classes = {item["descriptor"]: item for item in index["classes"]}
            base = classes[f"{DESCRIPTOR}BaseActivity;"]
            activity = classes[f"{DESCRIPTOR}ExampleActivity;"]
            helper = classes[f"{DESCRIPTOR}ExampleHelper;"]
            self.assertEqual(activity["superclass"], base["descriptor"])
            self.assertEqual((base["dex_file"], helper["dex_file"]), ("classes.dex", "classes2.dex"))
            declarations = {method["id"] for method in helper["methods"]}
            int_method = f"{helper['descriptor']}->record(I)V"
            string_method = f"{helper['descriptor']}->record(Ljava/lang/String;)V"
            self.assertTrue({int_method, string_method} <= declarations)
            callback = next(method for method in base["methods"] if method["signature"] == CREATE)
            self.assertEqual([
                (site["dex_file"], site["instruction_offset"], site["file_offset"],
                 site["opcode"], site["target_method"])
                for site in callback["invokes"]
            ], [
                ("classes.dex", 0, 0x19C, "invoke-super", f"Landroid/app/Activity;->{CREATE}"),
                ("classes.dex", 4, 0x1A4, "invoke-static", int_method),
                ("classes.dex", 9, 0x1AE, "invoke-static", string_method),
            ])
            self.assertEqual([entry["component"] for entry in roots["roots"]],
                             [f"{PACKAGE}.ExampleActivity", f"{PACKAGE}.ExampleAlias"])
            for entry in roots["roots"]:
                self.assertEqual(entry["implementation"], f"{PACKAGE}.ExampleActivity")
                inherited, external = entry["callbacks"]
                self.assertEqual(inherited["status"], "resolved")
                self.assertEqual(inherited["method_id"], callback["id"])
                self.assertEqual(external["status"], "external_superclass")
                self.assertEqual(external["external_class"], "Landroid/app/Activity;")

            standalone = root / "standalone"
            self.cli("dex-index", APK, "--out", standalone)
            self.assertEqual((standalone / "dex-index.json").read_bytes(), (out / "dex-index.json").read_bytes())
            resolved = root / "resolved"
            self.cli("activity-roots", standalone / "dex-index.json", out / "component-inventory.json",
                     "--out", resolved, "--callback", CREATE, "--callback", "onResume()V")
            self.assertEqual(read_json(resolved / "activity-roots.json"), roots)

    def test_invalid_dex_blocks_downstream(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            apk = root / "corrupt.apk"
            with ZipFile(APK) as source, ZipFile(apk, "w") as modified:
                for name in source.namelist():
                    data = source.read(name)
                    if name == "classes2.dex":
                        data = data[:-1] + bytes([data[-1] ^ 1])
                    modified.writestr(name, data)
            out = root / "run"
            result = self.cli("run", apk, "--out", out, expected_code=1)
            self.assertIn("Cannot index classes2.dex", result.stderr)
            run = read_json(out / "run.json")
            self.assertEqual(run["stages"]["intake"], "passed")
            self.assertEqual(run["stages"]["manifest"], "passed")
            self.assertEqual(run["stages"]["dex_index"], "failed")
            self.assertEqual(run["stages"]["call_graph"], "blocked")
            self.assertFalse((out / "dex-index.json").exists())
            self.assertFalse((out / "activity-roots.json").exists())
