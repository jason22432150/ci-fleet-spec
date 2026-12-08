"""Hosted Windows candidate lifecycle and read-only WebView2 content smoke.

Use only the exact child PID and its visible main window. Normal WM_CLOSE
must result in exit zero; forced cleanup is never success.
"""
import ctypes
from ctypes import wintypes as W
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import time

TITLE = "CI Fleet — 離線診斷"
UIA_PASS = "PASS: Windows WebView2 offline accessibility content"
FINAL_PASS = ("PASS: Windows native lifecycle and cleanup; "
              "WebView2 accessibility content verified; runtime IPC/CSP unverified")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def verify_inspection(inspection):
    require(inspection.returncode == 0 and UIA_PASS in inspection.stdout.splitlines(),
            "Native WebView2 content check failed: " + inspection.stderr[-1200:])


def api():
    u = ctypes.WinDLL("user32", use_last_error=True)
    callback = ctypes.WINFUNCTYPE(W.BOOL, W.HWND, W.LPARAM)
    u.EnumWindows.argtypes = [callback, W.LPARAM]
    u.EnumWindows.restype = W.BOOL
    u.GetWindowThreadProcessId.argtypes = [W.HWND, ctypes.POINTER(W.DWORD)]
    u.GetWindowThreadProcessId.restype = W.DWORD
    u.IsWindowVisible.argtypes = [W.HWND]
    u.IsWindowVisible.restype = W.BOOL
    u.GetWindowTextW.argtypes = [W.HWND, W.LPWSTR, ctypes.c_int]
    u.GetWindowTextW.restype = ctypes.c_int
    u.PostMessageW.argtypes = [W.HWND, W.UINT, W.WPARAM, W.LPARAM]
    u.PostMessageW.restype = W.BOOL
    return u, callback


def windows(u, callback, pid):
    result = []
    @callback
    def visit(hwnd, _):
        owner = W.DWORD()
        if u.GetWindowThreadProcessId(hwnd, ctypes.byref(owner)) and owner.value == pid and u.IsWindowVisible(hwnd):
            text = ctypes.create_unicode_buffer(1024)
            if u.GetWindowTextW(hwnd, text, len(text)):
                result.append((hwnd, text.value))
        return True
    require(u.EnumWindows(visit, 0), "EnumWindows failed")
    return result


def cleanup_runtime(root):
    """Retry transient sharing/lock and directory-not-empty races on our own directory."""
    deadline = time.monotonic() + 30
    while True:
        try:
            shutil.rmtree(root)
        except FileNotFoundError:
            if not root.exists():
                return
            raise
        except OSError as exc:
            if getattr(exc, "winerror", None) not in (32, 33, 145) or time.monotonic() >= deadline:
                raise
            time.sleep(0.5)
        else:
            return


def main():
    require(sys.platform == "win32" and os.environ.get("CI") == "true"
            and os.environ.get("GITHUB_ACTIONS") == "true",
            "Hosted Windows CI only")
    require(len(sys.argv) == 2, "Usage: windows-native-lifecycle.py CANDIDATE")
    binary = Path(sys.argv[1]).resolve(strict=True)
    require(binary.is_file() and binary.name == "cifleet-desktop.exe", "Unexpected candidate")
    u, callback = api()
    root = Path(tempfile.mkdtemp(prefix="cifleet-win-runtime-"))
    try:
        env = {}
        for name in ("SystemRoot", "WINDIR", "SystemDrive", "COMSPEC", "ProgramFiles",
                     "ProgramFiles(x86)", "CommonProgramFiles", "CommonProgramFiles(x86)",
                     "ProgramData", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS"):
            if name in os.environ:
                env[name] = os.environ[name]
        require("SystemRoot" in env, "Missing Windows system root")
        env["PATH"] = str(Path(env["SystemRoot"]) / "System32") + ";" + env["SystemRoot"]
        for name, subdir in (("USERPROFILE", "home"), ("APPDATA", "roaming"),
                             ("LOCALAPPDATA", "local"), ("TEMP", "tmp"),
                             ("TMP", "tmp"), ("WEBVIEW2_USER_DATA_FOLDER", "webview")):
            path = root / subdir
            path.mkdir(exist_ok=True)
            env[name] = str(path)
        for cycle in (1, 2):
            with (root / ("cycle-" + str(cycle) + ".log")).open("wb") as log:
                child = subprocess.Popen([str(binary)], cwd=root, env=env,
                                         stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
                try:
                    deadline = time.monotonic() + 60
                    hwnd = None
                    while time.monotonic() < deadline:
                        require(child.poll() is None, "Candidate exited before window appeared")
                        matches = windows(u, callback, child.pid)
                        exact = [handle for handle, title in matches if title == TITLE]
                        if exact:
                            require(len(exact) == 1 and len(matches) == 1,
                                    "Unexpected additional visible titled window")
                            hwnd = exact[0]
                            break
                        time.sleep(0.25)
                    require(hwnd is not None, "No candidate main window in hosted desktop session")
                    owner = W.DWORD()
                    require(child.poll() is None and u.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
                            and owner.value == child.pid, "Window ownership changed")
                    # Inspect the real child WebView2 accessibility tree, without
                    # enabling CDP, a debug port, test IPC commands or app changes.
                    inspector = Path(__file__).with_name("windows-native-webview-uia.ps1").resolve(strict=True)
                    powershell = Path(env["SystemRoot"]) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
                    require(powershell.is_file(), "System PowerShell is unavailable")
                    check_env = dict(env, CI="true", GITHUB_ACTIONS="true")
                    inspection = subprocess.run(
                        [str(powershell), "-NoProfile", "-NonInteractive",
                         "-ExecutionPolicy", "RemoteSigned", "-File", str(inspector),
                         "-ProcessId", str(child.pid), "-WindowHandle", str(hwnd)],
                        cwd=root, env=check_env, capture_output=True,
                        text=True, encoding="utf-8", errors="replace", timeout=40)
                    verify_inspection(inspection)
                    print("PASS: Windows WebView2 real offline content cycle", cycle, flush=True)
                    identity_script = Path(__file__).with_name(
                        "windows-webview2-observed-runtime.ps1").resolve(strict=True)
                    identity = subprocess.run(
                        [str(powershell), "-NoProfile", "-NonInteractive",
                         "-ExecutionPolicy", "RemoteSigned", "-File", str(identity_script),
                         "-CandidatePid", str(child.pid), "-CandidatePath", str(binary),
                         "-ProfilePath", env["WEBVIEW2_USER_DATA_FOLDER"]],
                        cwd=root, env=check_env, capture_output=True,
                        text=True, encoding="utf-8", errors="replace", timeout=35)
                    require(identity.returncode == 0 and
                            "PASS: observed candidate WebView2 browser identity" in identity.stdout.splitlines(),
                            "Observed WebView2 identity failed: " + identity.stderr[-1200:])
                    print(identity.stdout.strip(), flush=True)
                    require(child.poll() is None and u.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
                            and owner.value == child.pid, "Window ownership changed after identity check")
                    require(u.PostMessageW(hwnd, 0x0010, 0, 0), "WM_CLOSE failed")
                    require(child.wait(timeout=30) == 0, "Normal window close did not exit zero")
                    print("PASS: Windows candidate native launch/WM_CLOSE/exit 0 cycle", cycle, flush=True)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=10)
            # Only child process cleanup is permitted; do not kill unrelated
            # WebView processes or change machine-wide desktop settings.
    finally:
        cleanup_runtime(root)
    require(not root.exists(), "Runtime directory remains after cleanup")
    print(FINAL_PASS, flush=True)


if __name__ == "__main__":
    main()
