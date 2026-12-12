import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "stage1"
EXPECTED = json.loads((FIXTURES / "expected.json").read_text(encoding="utf-8"))


class IntakeAcceptance(unittest.TestCase):
    def run_cli(self, command, apk, out):
        return subprocess.run([
            sys.executable, "-B", "-m", "intent_hunter", command, apk, "--out", out,
        ], cwd=ROOT, capture_output=True, text=True)

    def read_json(self, path):
        return json.loads(path.read_text(encoding="utf-8"))

    def assert_failed(self, command, apk, out, diagnostic):
        result = self.run_cli(command, apk, out)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("[intake] Starting", result.stderr)
        self.assertIn("[intake] Failed", result.stderr)
        self.assertNotIn("[manifest] Starting", result.stderr)
        self.assertEqual({path.name for path in out.iterdir()}, {"run.json"})
        record = self.read_json(out / "run.json")
        self.assertEqual(record["diagnostics"][0]["code"], diagnostic)
        self.assertEqual(record["stages"]["intake"], "failed")
        downstream = {name: status for name, status in record["stages"].items()
                      if name != "intake"}
        self.assertEqual(len(downstream), 7)
        self.assertEqual(set(downstream.values()), {"blocked"})

    def test_multidex_and_standalone_agent(self):
        name = "multidex.apk"
        apk = FIXTURES / name
        expected = EXPECTED[name]
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            out = root / "intake"
            result = self.run_cli("intake", apk, out)
            self.assertEqual(result.returncode, expected["exit_code"], result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertIn("[intake] Starting", result.stderr)
            self.assertRegex(result.stderr, r"Checking ZIP members \d+/\d+")
            self.assertIn("[intake] Completed", result.stderr)
            self.assertNotIn("\x1b", result.stderr)
            record = self.read_json(out / "run.json")
            inventory = self.read_json(out / "apk-inventory.json")
            digest = hashlib.sha256(apk.read_bytes()).hexdigest()
            self.assertEqual(record["schema_version"], 1)
            self.assertEqual(inventory["schema_version"], 1)
            self.assertEqual(record["apk"], {"name": name, "sha256": digest})
            self.assertEqual(inventory["apk_sha256"], digest)
            self.assertEqual(record["tools"]["python"], ".".join(map(str, sys.version_info[:3])))
            self.assertEqual(record["stages"]["intake"], "passed")
            self.assertEqual(record["stages"]["manifest"], "pending")
            self.assertEqual(record["diagnostics"], [])
            dex_files = inventory["dex_files"]
            self.assertEqual(len(dex_files), len(expected["dex_files"]))
            with ZipFile(apk) as archive:
                for dex, wanted in zip(dex_files, expected["dex_files"]):
                    contents = archive.read(wanted["name"])
                    self.assertEqual(dex, dict(
                        wanted, size=len(contents), sha256=hashlib.sha256(contents).hexdigest()
                    ))
            standalone = root / "repeat"
            result = self.run_cli("intake", apk, standalone)
            self.assertEqual(result.returncode, 0, result.stderr)
            for filename in ("run.json", "apk-inventory.json"):
                self.assertEqual((out / filename).read_bytes(),
                                 (standalone / filename).read_bytes())
            result = self.run_cli("run", apk, out)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(record, self.read_json(out / "run.json"))

    def test_failed_prerequisites(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ("malformed.apk", "split.apk"):
                with self.subTest(name=name):
                    self.assert_failed(
                        "run", FIXTURES / name, root / name, EXPECTED[name]["diagnostic"]
                    )

    def test_zip_with_invalid_manifest(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            apk = root / "invalid.apk"
            with ZipFile(apk, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"<manifest/>")
            self.assert_failed("intake", apk, root / "out", "invalid_manifest")


if __name__ == "__main__":
    unittest.main()
