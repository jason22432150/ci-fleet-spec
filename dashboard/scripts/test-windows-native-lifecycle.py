"""Unit regression for Windows UIA result gate; does not launch a GUI."""
import copy
import json
import runpy
from pathlib import Path
from subprocess import CompletedProcess, TimeoutExpired
from unittest.mock import patch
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



class CorrelationTests(unittest.TestCase):
    def setUp(self):
        self.runtime = dict(path=r"C:\Runtime\msedgewebview2.exe", version="158.0.4370.45",
                            sha256="A" * 64, signature_status="Valid", signer="Microsoft Corporation",
                            signer_thumbprint="B" * 40, valid_microsoft_signature=True)
        self.driver = dict(self.runtime, path=r"C:\Driver\msedgedriver.exe", sha256="C" * 64)
        self.inventory = dict(runtime_candidates=[self.runtime], driver_candidates=[self.driver],
                              driver_provenance_approved=False, driver_launched=False,
                              runtime_ipc_csp_verified=False)
        self.observed = dict(self.runtime, candidate_pid=10, browser_pid=20,
                             parent_and_profile_matched=True)

    def check(self):
        return smoke["correlate_runtime"](self.inventory, self.observed, 10)

    def test_runtime_and_driver_match_without_execution_approval(self):
        result = self.check()
        self.assertEqual(result, dict(runtime_matched=True, compatible_signed_driver_count=1,
                                     driver_execution_approved=False, runtime_ipc_csp_verified=False))

    def test_runtime_changes_rejected(self):
        original = copy.deepcopy(self.observed)
        for field, value in (("path", r"C:\Other\msedgewebview2.exe"), ("sha256", "D" * 64),
                             ("version", "158.0.4370.46"), ("signer_thumbprint", "E" * 40),
                             ("signature_status", "NotSigned"), ("candidate_pid", 11),
                             ("browser_pid", 10), ("parent_and_profile_matched", False)):
            with self.subTest(field=field):
                self.observed = dict(original, **{field: value})
                with self.assertRaises(RuntimeError):
                    self.check()

    def test_duplicate_runtime_rejected(self):
        self.inventory["runtime_candidates"].append(copy.deepcopy(self.runtime))
        with self.assertRaises(RuntimeError):
            self.check()

    def test_bad_or_missing_driver_is_no_go(self):
        for candidates in ([], [dict(self.driver, signature_status="NotSigned")],
                           [dict(self.driver, version="158.0.4371.1")]):
            self.inventory["driver_candidates"] = candidates
            self.assertEqual(self.check()["compatible_signed_driver_count"], 0)
            self.assertFalse(self.check()["driver_execution_approved"])

    def test_ambiguous_drivers_never_approved(self):
        self.inventory["driver_candidates"].append(dict(self.driver, path=r"C:\Other\msedgedriver.exe"))
        self.assertEqual(self.check()["compatible_signed_driver_count"], 2)
        self.assertFalse(self.check()["driver_execution_approved"])

    def test_false_approval_claim_rejected(self):
        self.inventory["driver_launched"] = True
        with self.assertRaises(RuntimeError):
            self.check()

    def test_evidence_parser_rejects_missing_duplicate_and_failed(self):
        read = smoke["read_evidence"]
        record = "DATA: " + json.dumps({"ok": True}) + "\n"
        self.assertEqual(read(CompletedProcess([], 0, record + "PASS\n", ""), "DATA: ", "PASS"),
                         {"ok": True})
        for code, output in ((0, record), (0, record * 2 + "PASS\n"),
                             (0, record + "PASS\nPASS\n"), (1, record + "PASS\n")):
            with self.subTest(code=code, output=output):
                with self.assertRaises(RuntimeError):
                    read(CompletedProcess([], code, output, ""), "DATA: ", "PASS")



class IdentityDiagnosticsTests(unittest.TestCase):
    def test_stage_allowlist_bytes_and_text(self):
        data = "WEBVIEW2 STAGE: start\nsensitive command line\nWEBVIEW2 STAGE: signature-check\nWEBVIEW2 STAGE: unexpected"
        expected = ["WEBVIEW2 STAGE: start", "WEBVIEW2 STAGE: signature-check"]
        self.assertEqual(smoke["identity_stages"](data), expected)
        self.assertEqual(smoke["identity_stages"](data.encode()), expected)
        self.assertEqual(smoke["identity_stages"](None), [])

    def test_timeout_still_fails_with_last_stage(self):
        error = TimeoutExpired(["fixture"], 35, stderr=b"WEBVIEW2 STAGE: hash-check\nprivate")
        with patch("subprocess.run", side_effect=error):
            with self.assertRaisesRegex(RuntimeError, "last reported stage: WEBVIEW2 STAGE: hash-check"):
                smoke["run_identity"](["fixture"], root=Path("."), env={})


if __name__ == "__main__":
    unittest.main()
