"""Hosted Linux-only WebKitGTK runtime smoke. No app-side test command.

The native driver controls only the disposable, bundled offline app.
No remote URL, production checkpoint, credentials or network service.
"""
import json
import os
import pathlib
import signal
import socket
import subprocess
import tempfile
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
                request("DELETE", prefix)
                session = None
                print("PASS: WebDriver session shutdown", flush=True)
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
