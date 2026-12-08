"""Regression tests for bounded EWMH startup readiness; no real X server."""
import importlib.util
import pathlib
import subprocess
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("native_lifecycle", pathlib.Path(__file__).with_name("linux-native-lifecycle.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class WindowManagerReadinessTests(unittest.TestCase):
    def setUp(self):
        self.wm = Mock()
        self.wm.poll.return_value = None
        self.env = {}
        self.failure = subprocess.CalledProcessError(1, ["/usr/bin/wmctrl", "-l"], stderr="client list not ready")

    def test_manager_ready_before_client_list(self):
        with patch.object(module, "run", side_effect=["Name: Openbox", self.failure, "Name: Openbox", ""]) as run, patch.object(module.time, "sleep"):
            module.wait_for_empty_desktop(self.wm, self.env)
        self.assertEqual([call.args[0][-1] for call in run.call_args_list], ["-m", "-l", "-m", "-l"])

    def test_list_failure_is_not_empty(self):
        with patch.object(module, "run", side_effect=["Name: Openbox", self.failure]), patch.object(module.time, "monotonic", side_effect=[0, 0, 2]), patch.object(module.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, "Timeout: EWMH"):
                module.wait_for_empty_desktop(self.wm, self.env, seconds=1)

    def test_nonempty_desktop_fails(self):
        with patch.object(module, "run", side_effect=["Name: Openbox", "0x123 window"]):
            with self.assertRaisesRegex(RuntimeError, "not empty"):
                module.wait_for_empty_desktop(self.wm, self.env)

    def test_manager_exit_fails(self):
        self.wm.poll.return_value = 1
        with patch.object(module, "run") as run:
            with self.assertRaisesRegex(RuntimeError, "manager exited"):
                module.wait_for_empty_desktop(self.wm, self.env)
            run.assert_not_called()

    def test_empty_manager_metadata_not_ready(self):
        with patch.object(module, "run", side_effect=["", "Name: Openbox", ""]) as run, patch.object(module.time, "sleep"):
            module.wait_for_empty_desktop(self.wm, self.env)
        self.assertEqual([call.args[0][-1] for call in run.call_args_list], ["-m", "-m", "-l"])

if __name__ == "__main__":
    unittest.main(verbosity=2)
