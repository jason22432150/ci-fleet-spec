"""Synthetic completion evidence regression; no native processes launched."""
import runpy
import tempfile
from pathlib import Path
import unittest

check = runpy.run_path(str(Path(__file__).with_name("windows-synthetic-job-object.py")))["validate_completion"]


class CompletionTests(unittest.TestCase):
    def test_forced_zero_and_nonzero_codes_are_not_normal_success(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for codes in ((0, 0), (1, 0), (1, 1)):
                check(root, True, *codes, 1)
                with self.assertRaises(RuntimeError):
                    check(root, False, *codes, 1)

    def test_forced_rejects_any_normal_marker(self):
        for marker in ("stop", "child.normal", "parent.normal"):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / marker).touch()
                with self.assertRaises(RuntimeError):
                    check(root, True, 0, 0, 1)

    def test_normal_requires_all_markers_and_zero_codes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for marker in ("stop", "child.normal", "parent.normal"):
                with self.assertRaises(RuntimeError):
                    check(root, False, 0, 0, 1)
                (root / marker).touch()
            check(root, False, 0, 0, 1)
            with self.assertRaises(RuntimeError):
                check(root, False, 1, 0, 1)

    def test_timeout_never_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(RuntimeError):
                check(Path(directory), True, 0, 0, 45)


if __name__ == "__main__":
    unittest.main()
