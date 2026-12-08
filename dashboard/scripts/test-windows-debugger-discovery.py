"""Discovery policy regressions; no native process, registry or network access."""
import copy
import json
from pathlib import Path
import runpy
import unittest

probe = runpy.run_path(str(Path(__file__).with_name("windows-debugger-discovery.py")))


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.target = dict(type="page", id="ABC123", url="http://tauri.localhost/",
                           webSocketDebuggerUrl="ws://127.0.0.1:12345/devtools/page/ABC123")

    def check(self, targets):
        return probe["validate_target"](200, json.dumps(targets).encode(), 12345)

    def test_exact_offline_target(self):
        self.assertTrue(self.check([self.target]))
        self.assertTrue(self.check([dict(self.target, url="http://tauri.localhost/index.html")]))

    def test_reject_wrong_targets(self):
        for targets in ([], [self.target, self.target],
                        [dict(self.target, type="iframe")],
                        [dict(self.target, url="http://tauri.localhost/?unexpected")],
                        [dict(self.target, url="https://tauri.localhost/")],
                        [dict(self.target, webSocketDebuggerUrl="ws://192.0.2.1:12345/devtools/page/ABC123")],
                        [dict(self.target, webSocketDebuggerUrl="ws://127.0.0.1:12346/devtools/page/ABC123")],
                        [dict(self.target, webSocketDebuggerUrl="ws://127.0.0.1:12345/devtools/page/OTHER")],
                        [dict(self.target, webSocketDebuggerUrl="ws://user@127.0.0.1:12345/devtools/page/ABC123")]):
            with self.subTest(targets=targets), self.assertRaises(RuntimeError):
                self.check(targets)

    def test_listener_identity(self):
        rows = [(42, "127.0.0.1", 12345)]
        self.assertEqual(probe["validate_debug_listeners"](rows, {41, 42}, 42), 12345)
        self.assertEqual(probe["validate_debug_listeners"](rows + [(42, "::1", 12345)], {41, 42}, 42), 12345)
        for bad in ([], [(42, "0.0.0.0", 12345)], [(42, "::1", 12345)],
                    rows + [(41, "127.0.0.1", 12346)],
                    rows + [(55, "::1", 12345)], rows + [(42, "::1", 12346)]):
            with self.subTest(rows=bad), self.assertRaises(RuntimeError):
                probe["validate_debug_listeners"](bad, {41, 42}, 42)

    def test_cleanup_rejects_remaining_listener(self):
        probe["verify_cleanup"]([], {41, 42}, {12345})
        for rows in ([(42, "::1", 12346)], [(55, "::1", 12345)]):
            with self.assertRaises(RuntimeError):
                probe["verify_cleanup"](rows, {41, 42}, {12345})


if __name__ == "__main__":
    unittest.main()
