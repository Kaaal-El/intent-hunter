import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from intent_hunter import __main__ as cli, components


class ActivityEligibilityTests(unittest.TestCase):
    def test_manifest_exclusions_follow_activity_and_alias_permissions(self):
        manifest = components.parse_manifest(b"""
            <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="example">
                <application android:permission="example.APP">
                    <activity android:name=".Inherited" android:exported="true" />
                    <activity android:name=".Open" android:exported="true" android:permission="" />
                    <activity-alias android:name=".OpenAlias" android:exported="true"
                        android:targetActivity=".Inherited" />
                    <activity-alias android:name=".GuardedAlias" android:exported="true"
                        android:targetActivity=".Open" android:permission="example.START" />
                    <activity android:name=".UnknownEnabled" android:exported="true"
                        android:enabled="@bool/enabled" />
                    <activity android:name=".UnknownExport" android:exported="@bool/exported" />
                    <activity android:name=".Duplicate" android:exported="true" />
                    <activity android:name=".Duplicate" android:exported="true" />
                    <activity-alias android:name=".MissingTarget" android:exported="true"
                        android:targetActivity=".Absent" />
                </application>
            </manifest>
        """)
        reasons = {row["name"]: row["activity_exclusion"] for row in components.inventory(manifest)["components"]}
        self.assertEqual(reasons, {
            "example.Inherited": "activity requires launch permission example.APP",
            "example.Open": None,
            "example.OpenAlias": None,
            "example.GuardedAlias": "activity requires launch permission example.START",
            "example.UnknownEnabled": "activity or application enabled state could not be resolved",
            "example.UnknownExport": "activity export status could not be resolved",
            "example.Duplicate": "activity declaration is ambiguous",
            "example.MissingTarget": "alias target is missing or ambiguous",
        })

    def test_explicit_selection_reports_the_exclusion_reason(self):
        with TemporaryDirectory() as folder:
            graph = Path(folder) / "call-graph.json"
            graph.write_text(json.dumps({
                "roots": [{"component": "example.Open"}],
                "excluded_activities": [{"component": "example.Guarded", "reason": "activity is disabled"}],
            }))
            self.assertEqual(cli.select_activities(graph, ["example.Open"]), ("example.Open",))
            with self.assertRaisesRegex(ValueError, "ineligible because activity is disabled"):
                cli.select_activities(graph, ["example.Open,example.Guarded"])

    def test_interactive_selection_prompts_for_one_eligible_activity(self):
        with TemporaryDirectory() as folder:
            graph = Path(folder) / "call-graph.json"
            graph.write_text(json.dumps({
                "roots": [{"component": "example.Open"}],
                "excluded_activities": [],
            }))
            terminal = io.StringIO()
            with patch.object(cli.sys.stdin, "isatty", return_value=True), cli.progress.console(terminal):
                with patch.object(cli, "activity_choice", return_value="1") as choice:
                    self.assertEqual(cli.select_activities(graph), ("example.Open",))
                choice.assert_called_once_with()
            self.assertIn("1) example.Open", terminal.getvalue())
