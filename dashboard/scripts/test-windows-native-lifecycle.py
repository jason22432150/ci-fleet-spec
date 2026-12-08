"""Unit regression for Windows UIA result gate; does not launch a GUI."""
import runpy
from pathlib import Path
from subprocess import CompletedProcess
import unittest

smoke = runpy.run_path(str(Path(__file__).with_name("windows-native-lifecycle.py")))
MARKER = "PASS: Windows WebView2 offline accessibility content"


class InspectionTests(unittest.TestCase):
    def test_exact_marker_and_success(self):
        smoke["verify_inspection"](CompletedProcess([], 0, MARKER + "\n", ""))

    def test_reject_missing_or_partial_marker_and_nonzero_exit(self):
        for code, stdout in ((0, ""), (0, "not " + MARKER),
                             (0, MARKER + " extra"), (1, MARKER)):
            with self.subTest(code=code, stdout=stdout):
                with self.assertRaises(RuntimeError):
                    smoke["verify_inspection"](CompletedProcess([], code, stdout, "failure"))

    def test_summary_limits(self):
        self.assertEqual(smoke["FINAL_PASS"],
                         "PASS: Windows native lifecycle and cleanup; "
                         "WebView2 accessibility content verified; runtime IPC/CSP unverified")


if __name__ == "__main__":
    unittest.main()
