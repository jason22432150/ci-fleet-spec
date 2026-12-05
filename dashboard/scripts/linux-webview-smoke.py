"""Hosted Linux-only WebKitGTK runtime smoke. No app-side test command.

The native driver controls only the disposable, bundled offline app.
No remote URL, production checkpoint, credentials or network service.
"""
import contextlib
import http.server
import json
import os
import pathlib
import signal
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

ELEMENT = "element-6066-11e4-a52e-4f735466cecf"
APP = pathlib.Path("src-tauri/target/debug/cifleet-desktop").resolve(strict=True)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def require(condition, message):
    if not condition:
        raise RuntimeError(message)

def wait_for(check, label, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.2)
    raise RuntimeError("Timeout: " + label)

@contextlib.contextmanager
def loopback_canary():
    """Record real requests to a synthetic local-only HTTP endpoint."""
    hits = []
    lock = threading.Lock()

    class Canary(http.server.BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(2)

        def do_GET(self):
            with lock:
                hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", "6")
            self.end_headers()
            self.wfile.write(b"canary")

        def log_message(self, *_args):
            pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Canary) as server:
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1},
                                  daemon=True)
        worker.start()
        try:
            origin = f"http://127.0.0.1:{server.server_port}"
            # Positive control: the sink is actually reachable and counts requests.
            with opener.open(origin + "/control", timeout=2) as response:
                require(response.read(16) == b"canary", "Canary positive control failed")
            with lock:
                require(hits == ["/control"], "Unexpected positive control")
            def observed():
                with lock:
                    return list(hits)
            yield origin, observed
        finally:
            server.shutdown()
            worker.join(timeout=3)
            require(not worker.is_alive(), "Canary did not stop")

def main():
    require(os.getuid() != 0, "WebView smoke must be unprivileged")
    require(os.environ.get("CI") == "true" and os.environ.get("GITHUB_ACTIONS") == "true",
            "Hosted CI only")
    require(bool(os.environ.get("DISPLAY")), "Virtual display required")
    with tempfile.TemporaryDirectory(prefix="cifleet-webview-") as directory:
        root = pathlib.Path(directory)
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": str(root),
            "XDG_CACHE_HOME": str(root / "cache"),
            "XDG_CONFIG_HOME": str(root / "config"),
            "XDG_DATA_HOME": str(root / "data"),
            "XDG_RUNTIME_DIR": str(root / "runtime"),
            "DISPLAY": os.environ["DISPLAY"],
            "GDK_BACKEND": "x11",
            "TAURI_WEBVIEW_AUTOMATION": "true",
            "LANG": "C.UTF-8",
        }
        if "XAUTHORITY" in os.environ:
            env["XAUTHORITY"] = os.environ["XAUTHORITY"]
        if "DBUS_SESSION_BUS_ADDRESS" in os.environ:
            env["DBUS_SESSION_BUS_ADDRESS"] = os.environ["DBUS_SESSION_BUS_ADDRESS"]
        (root / "runtime").mkdir(mode=0o700)
        # Ephemeral port selection is not a security boundary. This job
        # runs only on a disposable hosted VM with no application secrets.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        endpoint = f"http://127.0.0.1:{port}"
        def request(method, path, payload=None, timeout=30):
            body = None if payload is None else json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(endpoint + path, data=body, method=method,
                                         headers={"Content-Type": "application/json"})
            try:
                with opener.open(req, timeout=timeout) as response:
                    raw = response.read(1024 * 1024 + 1)
            except urllib.error.HTTPError as err:
                raise RuntimeError(f"WebDriver {method} {path}: HTTP {err.code}") from None
            require(len(raw) <= 1024 * 1024, "Unexpected driver response size")
            value = json.loads(raw)["value"]
            require(not isinstance(value, dict) or "error" not in value,
                    "WebDriver protocol error")
            return value
        with (root / "driver.log").open("w+b") as log:
            driver = subprocess.Popen(
                ["/usr/bin/WebKitWebDriver", "--host=127.0.0.1", f"--port={port}"],
                env=env, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            session = None
            try:
                def ready():
                    require(driver.poll() is None, "WebKitWebDriver exited")
                    try:
                        return request("GET", "/status", timeout=2).get("ready") is True
                    except (OSError, RuntimeError):
                        return False
                wait_for(ready, "native driver")
                created = request("POST", "/session", {
                    "capabilities": {"alwaysMatch": {
                        "webkitgtk:browserOptions": {"binary": str(APP)},
                        "timeouts": {"script": 10000, "pageLoad": 15000, "implicit": 0},
                    }}
                }, timeout=45)
                session = created["sessionId"]
                require(isinstance(session, str) and bool(session), "Missing session")
                prefix = "/session/" + session
                def execute(script):
                    return request("POST", prefix + "/execute/sync", {"script": script, "args": []})
                def snapshot():
                    return execute("""
                        const root = document.querySelector('main.shell');
                        return { ready: !!root, heading: document.querySelector('h1')?.textContent,
                          notice: document.querySelector('[role=status]')?.textContent,
                          values: [...document.querySelectorAll('.metric strong')].map(e => e.textContent),
                          safety: document.querySelector('.warning strong')?.textContent,
                          rows: [...document.querySelectorAll('.details .rows div')].map(e => e.textContent),
                          hasGlobalTauri: typeof window.__TAURI__ !== 'undefined',
                          grid: getComputedStyle(document.querySelector('.metrics') || document.body).display,
                          origin: location.protocol + '//' + location.host };
                    """)
                wait_for(lambda: snapshot()["ready"], "React root")
                initial = snapshot()
                require(initial["origin"] == "tauri://localhost", "Unexpected app origin")
                require(initial["heading"] == "系統總覽" and initial["grid"] == "grid", "UI or CSS missing")
                require(initial["values"] == ["—"] * 4 and initial["notice"] == "尚未匯入診斷資料",
                        "Initial state is not unknown")
                require(not initial["hasGlobalTauri"] and "即時狀態未知" in initial["safety"],
                        "Offline security label or global API mismatch")
                print("PASS: native WebView, bundled React/CSS, unknown initial state", flush=True)

                # withGlobalTauri=false is not an IPC security boundary.
                # Exercise the actual internal invocation path in the
                # disposable WebView, not a mocked JS API.
                windows_before = request("GET", prefix + "/window/handles")
                probes = request("POST", prefix + "/execute/async", {
                    "script": """
                        const done = arguments[arguments.length - 1];
                        const invoke = window.__TAURI_INTERNALS__?.invoke;
                        if (typeof invoke !== 'function') {
                          done({ available: false, results: [] }); return;
                        }
                        const calls = [
                          ['app-version', 'plugin:app|version', {}],
                          ['window-title', 'plugin:window|set_title',
                            {label: 'main', value: 'CI Fleet synthetic ACL probe'}],
                        ];
                        Promise.all(calls.map(async ([label, command, args]) => {
                          try {
                            await Promise.race([
                              invoke(command, args),
                              new Promise((_, reject) => setTimeout(
                                () => reject(new Error('probe timeout')), 2500)),
                            ]);
                            return {label, denied: false};
                          } catch (err) {
                            const message = String(err);
                            return {label, denied: /not allowed|permission denied|not permitted|access denied/i.test(message)};
                          }
                        })).then(results => done({available: true, results}),
                          () => done({available: true, results: []}));
                    """,
                    "args": [],
                })
                require(probes == {"available": True, "results": [
                    {"label": "app-version", "denied": True},
                    {"label": "window-title", "denied": True},
                ]}, "Native IPC probes did not return explicit permission denial")
                require(request("GET", prefix + "/window/handles") == windows_before,
                        "Native window set changed")
                print("PASS: real Tauri IPC denies app metadata and native window mutation", flush=True)

                wait_for(lambda: execute("return document.getElementById('offline-bridge-state')?.textContent") ==
                         "桌面唯讀橋接 v1（非 Controller）", "native bridge UI handshake")
                bridge = request("POST", prefix + "/execute/async", {
                    "script": """
                        const done = arguments[arguments.length - 1];
                        window.__TAURI_INTERNALS__.invoke('offline_bridge_info', {})
                          .then(value => done({value}), () => done({failed: true}));
                    """,
                    "args": [],
                })
                require(bridge == {"value": "cifleet-offline-bridge-v1"},
                        "Unexpected native bridge contract")
                require(snapshot()["values"] == ["—"] * 4 and "即時狀態未知" in snapshot()["safety"],
                        "Handshake promoted unknown status")
                print("PASS: scoped constant native bridge and no live-status promotion", flush=True)

                with loopback_canary() as (canary, observed):
                    # Require actual browser CSP violation events, not merely
                    # a failed fetch (which could be caused by CORS or networking).
                    csp = request("POST", prefix + "/execute/async", {
                        "script": """
                            const origin = arguments[0];
                            const done = arguments[arguments.length - 1];
                            const expected = ['connect-src', 'img-src', 'frame-src'];
                            const denied = new Set();
                            const nodes = [];
                            let fetchRejected = false;
                            let finished = false;
                            const finish = () => {
                              if (finished) return;
                              finished = true;
                              clearTimeout(timer);
                              document.removeEventListener('securitypolicyviolation', observe);
                              for (const node of nodes) node.remove();
                              done({denied: [...denied].sort(), fetchRejected});
                            };
                            const complete = () => {
                              if (fetchRejected && expected.every(d => denied.has(d))) finish();
                            };
                            const observe = event => {
                              if (event.disposition === 'enforce' &&
                                  (event.blockedURI === origin ||
                                   event.blockedURI.startsWith(origin + '/')) &&
                                  expected.includes(event.effectiveDirective)) {
                                denied.add(event.effectiveDirective);
                                complete();
                              }
                            };
                            const timer = setTimeout(finish, 4000);
                            document.addEventListener('securitypolicyviolation', observe);
                            fetch(origin + '/fetch').then(() => finish(), () => {
                              fetchRejected = true; complete();
                            });
                            const img = document.createElement('img');
                            nodes.push(img); img.src = origin + '/image';
                            document.body.appendChild(img);
                            const frame = document.createElement('iframe');
                            nodes.push(frame); frame.src = origin + '/frame';
                            document.body.appendChild(frame);
                        """,
                        "args": [canary],
                    })
                    require(csp == {"denied": ["connect-src", "frame-src", "img-src"],
                                    "fetchRejected": True},
                            "Missing enforced CSP resource-denial events")
                    require(observed() == ["/control"], "CSP allowed a real HTTP request")
                    print("PASS: enforced CSP blocks fetch, image and frame requests", flush=True)

                    original_url = request("GET", prefix + "/url")
                    original_handles = request("GET", prefix + "/window/handles")
                    # Use ordinary DOM navigation, not WebDriver's navigate
                    # command which may override app browsing restrictions.
                    for destination in [canary + "/navigation",
                                        original_url.split("?", 1)[0] + "?synthetic=1",
                                        initial["origin"] + "/unexpected-page"]:
                        request("POST", prefix + "/execute/sync", {
                            "script": """
                                const link = document.createElement('a');
                                link.href = arguments[0];
                                document.body.appendChild(link);
                                link.click();
                                link.remove();
                                return true;
                            """,
                            "args": [destination],
                        })
                        # Give asynchronous navigation policy decisions time
                        # to settle, then verify the original document remains.
                        time.sleep(0.5)
                        require(request("GET", prefix + "/url") == original_url and
                                snapshot()["ready"], "Forbidden navigation changed the document")
                    require(observed() == ["/control"], "Navigation reached the HTTP sink")
                    print("PASS: external origin, query and unknown path navigation denied", flush=True)

                    # Real user-like WebDriver click for target=_blank.
                    execute("""
                        const link = document.createElement('a');
                        link.id = 'cifleet-popup-probe';
                        link.textContent = 'Synthetic popup probe';
                        link.href = 'tauri://localhost/index.html';
                        link.target = '_blank';
                        document.body.prepend(link);
                    """)
                    popup = request("POST", prefix + "/element", {
                        "using": "css selector", "value": "#cifleet-popup-probe",
                    })[ELEMENT]
                    request("POST", prefix + "/element/" + popup + "/click", {})
                    time.sleep(0.5)
                    require(request("GET", prefix + "/window/handles") == original_handles and
                            request("GET", prefix + "/url") == original_url and
                            snapshot()["ready"], "Popup opened or replaced the app window")
                    execute("document.getElementById('cifleet-popup-probe')?.remove()")
                    require(observed() == ["/control"], "Unexpected HTTP canary request")
                    print("PASS: new-window request leaves only the original app window", flush=True)

                fixture = {
                    "schema_version": 1, "source": "offline_checkpoint",
                    "checkpoint_revision": 8, "checkpoint_at": "2026-12-04T00:00:00Z",
                    "inspected_at": "2026-12-04T00:00:01Z", "recovery_relation": "unanchored",
                    "historical_hosts": 1, "historical_agents": 2, "historical_pools": 2,
                    "reservation_records": 2,
                    "lifecycle_records": {"reserved": 0, "provisioning": 0, "ready": 0,
                        "busy": 1, "cleaning": 0, "quarantined": 0, "released": 1},
                    "snapshot_within_max_age": True, "live_status_known": False,
                    "admission_allowed": False, "release_allowed": False, "cleanup_allowed": False,
                }
                def select_file(path):
                    element = request("POST", prefix + "/element",
                                      {"using": "css selector", "value": "input[type=file]"})[ELEMENT]
                    request("POST", prefix + "/element/" + element + "/value",
                            {"text": str(path), "value": list(str(path))})
                valid = root / "valid.json"
                valid.write_text(json.dumps(fixture), encoding="utf-8")
                select_file(valid)
                wait_for(lambda: snapshot()["notice"] == "已匯入歷史資料，來源尚未驗證", "valid import")
                imported = snapshot()
                require(imported["values"] == ["1", "2", "2", "2"], "Wrong aggregate values")
                require("忙碌1" in imported["rows"] and "即時執行中 Job未知" in imported["rows"]
                        and "調度 / 釋放 / 清理未啟用" in imported["rows"],
                        "Historical data misrepresented as live or authorized")
                print("PASS: real file-input import, historical counts and denied actions", flush=True)

                # Real Go CLI output, not a second hand-written status fixture.
                # The hosted workflow generates only synthetic input.
                cli_output = pathlib.Path(os.environ["CIFLEET_SYNTHETIC_STATUS"]).resolve(strict=True)
                require(cli_output.is_file() and cli_output.stat().st_size <= 65536,
                        "Invalid synthetic CLI output")
                cli_raw = cli_output.read_bytes()
                require(b"synthetic-private-" not in cli_raw, "CLI leaked synthetic identity")
                cli_data = json.loads(cli_raw)
                require(cli_data["checkpoint_revision"] == 5 and
                        cli_data["reservation_records"] == 1 and
                        cli_data["lifecycle_records"]["busy"] == 1 and
                        cli_data["snapshot_within_max_age"] is False,
                        "Unexpected CLI integration fixture")
                cli_file = root / "cli-status.json"
                cli_file.write_bytes(cli_raw)
                select_file(cli_file)
                wait_for(lambda: snapshot()["values"] == ["1", "1", "1", "1"],
                         "real Go CLI output import")
                cli_import = snapshot()
                require(cli_import["notice"] == "已匯入歷史資料，來源尚未驗證" and
                        "忙碌1" in cli_import["rows"] and
                        "即時執行中 Job未知" in cli_import["rows"] and
                        "調度 / 釋放 / 清理未啟用" in cli_import["rows"] and
                        any("已逾當時限制" in row for row in cli_import["rows"]),
                        "CLI data misrepresented in WebView")
                print("PASS: real Go CLI aggregate imported into native WebView without live authority", flush=True)

                # Empty stdout is the real output of a rejected CLI invocation.
                rejected_output = pathlib.Path(os.environ["CIFLEET_REJECTED_STATUS"]).resolve(strict=True)
                require(rejected_output.is_file() and rejected_output.stat().st_size == 0,
                        "Rejected CLI emitted status bytes")
                rejected_file = root / "rejected-cli.json"
                rejected_file.write_bytes(rejected_output.read_bytes())
                select_file(rejected_file)
                wait_for(lambda: "未載入任何紀錄" in snapshot()["notice"], "rejected CLI output")
                require(snapshot()["values"] == ["—"] * 4,
                        "Rejected CLI output retained prior historical data")
                print("PASS: rejected Go CLI empty output clears native WebView history", flush=True)
                select_file(cli_file)
                wait_for(lambda: snapshot()["values"] == ["1", "1", "1", "1"],
                         "recover from rejected CLI output")

                invalid = root / "invalid.json"
                invalid.write_text(json.dumps(dict(fixture, admission_allowed=True)), encoding="utf-8")
                select_file(invalid)
                wait_for(lambda: "未載入任何紀錄" in snapshot()["notice"], "unsafe import rejection")
                require(snapshot()["values"] == ["—"] * 4, "Previous state retained after invalid import")
                print("PASS: unsafe import rejected and previous data cleared", flush=True)

                select_file(valid)
                wait_for(lambda: snapshot()["values"] == ["1", "2", "2", "2"], "reimport")
                button = request("POST", prefix + "/element",
                                 {"using": "css selector", "value": ".actions button"})[ELEMENT]
                request("POST", prefix + "/element/" + button + "/click", {})
                wait_for(lambda: snapshot()["notice"] == "尚未匯入診斷資料", "clear")
                require(snapshot()["values"] == ["—"] * 4, "Clear failed")
                print("PASS: reimport and clear", flush=True)
                # Leave an imported snapshot in memory before closing. The
                # next session reuses the same isolated HOME/XDG directories.
                select_file(valid)
                wait_for(lambda: snapshot()["values"] == ["1", "2", "2", "2"], "pre-close import")
                request("DELETE", prefix)
                session = None
                print("PASS: WebDriver session shutdown", flush=True)
                created = request("POST", "/session", {
                    "capabilities": {"alwaysMatch": {
                        "webkitgtk:browserOptions": {"binary": str(APP)},
                        "timeouts": {"script": 10000, "pageLoad": 15000, "implicit": 0},
                    }}
                }, timeout=45)
                session = created["sessionId"]
                require(isinstance(session, str) and bool(session), "Missing restarted session")
                prefix = "/session/" + session
                wait_for(lambda: snapshot()["ready"], "restarted React root")
                restarted = snapshot()
                require(restarted["values"] == ["—"] * 4 and
                        restarted["notice"] == "尚未匯入診斷資料" and
                        "即時狀態未知" in restarted["safety"], "Restart retained imported state")
                wait_for(lambda: execute("return document.getElementById('offline-bridge-state')?.textContent") ==
                         "桌面唯讀橋接 v1（非 Controller）", "restarted bridge")
                request("DELETE", prefix)
                session = None
                print("PASS: fresh WebView session with same profile retains no imported snapshot", flush=True)
            except Exception:
                # Only the isolated synthetic test driver's last 8 KiB.
                # The driver environment contains no application credentials.
                log.flush()
                log.seek(max(0, log.seek(0, os.SEEK_END) - 8192))
                print("WebKitWebDriver diagnostic tail:", flush=True)
                print(log.read(8192).decode("utf-8", errors="replace"), flush=True)
                raise
            finally:
                if session is not None:
                    try:
                        request("DELETE", "/session/" + session, timeout=5)
                    except Exception:
                        pass
                # Scope cleanup to the driver process group created here.
                try:
                    os.killpg(driver.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    driver.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(driver.pid, signal.SIGKILL)
                    driver.wait(timeout=5)

if __name__ == "__main__":
    main()
