"""Hosted Linux native close/relaunch smoke, independent of WebDriver.

Start the actual executable directly with no automation flag. Openbox and
wmctrl use a private Xvfb display; EWMH close is a normal WM close request,
not a signal to the application. Only our own child process groups are
used for failure cleanup.
"""
import os
import pathlib
import re
import signal
import subprocess
import tempfile
import time

APP = pathlib.Path("src-tauri/target/debug/cifleet-desktop")
TITLE = "CI Fleet — 離線診斷"

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def run(args, env):
    return subprocess.run(args, env=env, check=True, capture_output=True,
                          text=True, encoding="utf-8", timeout=5).stdout

def stop(child):
    # Cleanup is not acceptance: only the normal-close path below counts.
    if child is None:
        return
    try:
        os.killpg(child.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        os.killpg(child.pid, signal.SIGKILL)
        child.wait(timeout=5)

def wait_for(fn, label, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = fn()
        if result:
            return result
        time.sleep(0.2)
    raise RuntimeError("Timeout: " + label)

def wait_for_empty_desktop(wm, env, seconds=15):
    # EWMH manager metadata may exist before _NET_CLIENT_LIST is readable.
    # Require successful queries for both. A failing list is not an empty list.
    last_failure = None

    def ready():
        nonlocal last_failure
        require(wm.poll() is None, "Window manager exited")
        try:
            if not run(["/usr/bin/wmctrl", "-m"], env).strip():
                return False
            windows = run(["/usr/bin/wmctrl", "-l"], env)
        except subprocess.CalledProcessError as exc:
            last_failure = (exc.returncode, str(exc.stderr or "")[-512:])
            return False
        require(not windows.strip(), "Virtual desktop is not empty")
        return True

    try:
        wait_for(ready, "EWMH manager and empty client list", seconds=seconds)
    except RuntimeError:
        if last_failure is not None:
            print(f"Last wmctrl failure: {last_failure!r}", flush=True)
        raise

def main():
    require(os.getuid() != 0 and os.environ.get("CI") == "true" and
            os.environ.get("GITHUB_ACTIONS") == "true", "Hosted unprivileged CI only")
    require(bool(os.environ.get("DISPLAY")), "Private virtual display required")
    with tempfile.TemporaryDirectory(prefix="cifleet-native-lifecycle-") as directory:
        root = pathlib.Path(directory)
        app = APP.resolve(strict=True)
        env = {
            "PATH": "/usr/bin:/bin", "HOME": str(root),
            "XDG_CONFIG_HOME": str(root / "config"),
            "XDG_CACHE_HOME": str(root / "cache"),
            "XDG_DATA_HOME": str(root / "data"),
            "XDG_RUNTIME_DIR": str(root / "runtime"),
            "DISPLAY": os.environ["DISPLAY"], "GDK_BACKEND": "x11",
            "LANG": "C.UTF-8",
        }
        for name in ("XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS"):
            if name in os.environ:
                env[name] = os.environ[name]
        (root / "runtime").mkdir(mode=0o700)
        wm = None
        child = None
        with (root / "native.log").open("w+b") as log:
            try:
                wm = subprocess.Popen(["/usr/bin/openbox", "--sm-disable"], env=env,
                                      stdout=log, stderr=subprocess.STDOUT,
                                      start_new_session=True)
                wait_for_empty_desktop(wm, env)
                print("PASS: EWMH manager and empty client list ready", flush=True)
                for attempt in (1, 2):
                    child = subprocess.Popen([str(app)], env=env, stdout=log,
                                             stderr=subprocess.STDOUT,
                                             start_new_session=True)
                    def find_window():
                        require(child.poll() is None, "Desktop exited before window appeared")
                        windows = run(["/usr/bin/wmctrl", "-lp"], env).splitlines()
                        # One window, exact title, and PID of the process we launched.
                        matches = []
                        for line in windows:
                            parts = line.split(maxsplit=4)
                            if len(parts) == 5 and parts[4] == TITLE:
                                require(parts[2] == str(child.pid), "Window PID mismatch")
                                require(re.fullmatch(r"0x[0-9a-fA-F]+", parts[0]), "Invalid XID")
                                matches.append(parts[0])
                        if matches:
                            require(len(matches) == 1 and len(windows) == 1,
                                    "Unexpected additional window")
                            return matches[0]
                        return None
                    xid = wait_for(find_window, "native main window")
                    run(["/usr/bin/wmctrl", "-ic", xid], env)
                    # Require normal exit, not a killed process or forced cleanup.
                    require(child.wait(timeout=15) == 0, "Native close did not exit cleanly")
                    wait_for(lambda: not run(["/usr/bin/wmctrl", "-l"], env).strip(),
                             "native window removal")
                    print(f"PASS: direct native launch/WM close/exit 0 cycle {attempt}", flush=True)
                    child = None
            except Exception:
                log.flush()
                log.seek(max(0, log.seek(0, os.SEEK_END) - 8192))
                print(log.read(8192).decode("utf-8", errors="replace"), flush=True)
                raise
            finally:
                stop(child)
                stop(wm)

if __name__ == "__main__":
    main()
