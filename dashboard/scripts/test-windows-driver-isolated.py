"""Driver-only policy regression, no process or network activity."""
from pathlib import Path
import runpy
import unittest

probe = runpy.run_path(str(Path(__file__).with_name("windows-driver-isolated.py")))


class DriverOnlyTests(unittest.TestCase):
    def test_endpoints(self):
        rows = [(42, "127.0.0.1", 12345), (42, "::1", 12345)]
        self.assertEqual(probe["validate_endpoints"](rows, 42), 12345)
        for bad in (rows[:1], rows + [(42, "::", 12345)],
                    rows + [(55, "127.0.0.1", 12345)],
                    [(42, "127.0.0.1", 12345), (42, "::1", 12346)]):
            with self.subTest(rows=bad), self.assertRaises(RuntimeError):
                probe["validate_endpoints"](bad, 42)

    def test_status(self):
        probe["validate_status"](200, b'{"value":{"ready":true}}')
        for status, body in ((500, b'{}'), (200, b'{"value":{"ready":false}}'),
                             (200, b'{"value":{"ready":true,"sessionId":"unexpected"}}'),
                             (200, b'{"value":{"ready":1}}'), (200, b' ' * 65537)):
            with self.subTest(status=status, body=body[:80]), self.assertRaises(RuntimeError):
                probe["validate_status"](status, body)

    def test_no_session_or_remote_request(self):
        for path in ("/session", "http://example.invalid/status", "/status?x"):
            with self.assertRaises(RuntimeError):
                probe["http_get"](12345, path)


if __name__ == "__main__":
    unittest.main()
