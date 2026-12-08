"""Hosted Windows candidate lifecycle and read-only WebView2 content smoke.

Use only the exact child PID and its visible main window. Normal WM_CLOSE
must result in exit zero; forced cleanup is never success.
"""
import ctypes
from ctypes import wintypes as W
import json
import ntpath
import os
import re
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



def read_evidence(result, prefix, marker):
    require(result.returncode == 0, "WebView2 evidence command failed: " + result.stderr[-1200:])
    lines = result.stdout.splitlines()
    records = [line[len(prefix):] for line in lines if line.startswith(prefix)]
    require(lines.count(marker) == 1 and len(records) == 1 and len(records[0]) <= 65536,
            "Missing, duplicate or oversized WebView2 evidence")
    evidence = json.loads(records[0])
    require(isinstance(evidence, dict), "Expected WebView2 evidence object")
    return evidence


def valid_file_evidence(record, filename):
    return (isinstance(record, dict) and isinstance(record.get("path"), str)
            and ntpath.isabs(record["path"])
            and ntpath.basename(record["path"]).casefold() == filename
            and isinstance(record.get("version"), str)
            and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+", record["version"]) is not None
            and record["version"] != "0.0.0.0"
            and isinstance(record.get("sha256"), str)
            and re.fullmatch(r"[0-9A-Fa-f]{64}", record["sha256"]) is not None
            and record.get("signature_status") == "Valid"
            and record.get("signer") == "Microsoft Corporation"
            and isinstance(record.get("signer_thumbprint"), str)
            and re.fullmatch(r"[0-9A-Fa-f]{40}", record["signer_thumbprint"]) is not None)


def correlate_runtime(inventory, observed, candidate_pid):
    require(observed.get("candidate_pid") == candidate_pid
            and type(observed.get("browser_pid")) is int and observed["browser_pid"] > 0
            and observed["browser_pid"] != candidate_pid
            and observed.get("parent_and_profile_matched") is True
            and valid_file_evidence(observed, "msedgewebview2.exe"),
            "Invalid observed runtime identity")
    runtimes = inventory.get("runtime_candidates")
    drivers = inventory.get("driver_candidates")
    require(isinstance(runtimes, list) and isinstance(drivers, list),
            "Invalid inventory candidates")
    require(all(inventory.get(flag) is False for flag in (
        "driver_provenance_approved", "driver_launched", "runtime_ipc_csp_verified")),
        "Inventory claims unapproved scope")
    matching = [r for r in runtimes if valid_file_evidence(r, "msedgewebview2.exe")
                and r.get("valid_microsoft_signature") is True
                and ntpath.normcase(ntpath.normpath(r["path"])) ==
                    ntpath.normcase(ntpath.normpath(observed["path"]))
                and r["version"] == observed["version"]
                and r["sha256"].lower() == observed["sha256"].lower()
                and r["signer_thumbprint"].lower() == observed["signer_thumbprint"].lower()]
    require(len(matching) == 1, "Observed runtime does not uniquely match same-run inventory")
    compatible = [r for r in drivers if valid_file_evidence(r, "msedgedriver.exe")
                  and r.get("valid_microsoft_signature") is True
                  and r["version"].split(".")[:3] == observed["version"].split(".")[:3]]
    # Driver readiness is deliberately independent of runtime identity.
    # No candidate or ambiguity is a NO-GO for driver execution, not a
    # reason to discard valid existing runtime evidence.
    return {"runtime_matched": True, "compatible_signed_driver_count": len(compatible),
            "driver_execution_approved": False, "runtime_ipc_csp_verified": False}



IDENTITY_STAGES = ("start", "parent-query", "browser-query", "wmi-setup",
                   "wmi-get", "wmi-enumeration", "browser-matched", "signature-check",
                   "hash-check", "identity-recheck", "complete")


def identity_stages(stderr):
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", errors="replace")
    allowed = {"WEBVIEW2 STAGE: " + stage for stage in IDENTITY_STAGES}
    return [line for line in (stderr or "").splitlines() if line in allowed]


def run_identity(command, *, root, env, timeout=35):
    try:
        result = subprocess.run(command, cwd=root, env=env, capture_output=True,
                                text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        for stage in identity_stages(exc.stderr):
            print(stage, flush=True)
        raise RuntimeError(f"WebView2 identity inspection timed out after {timeout}s; "
                           "last reported stage: " +
                           (identity_stages(exc.stderr) or ["unavailable"])[-1]) from exc
    for stage in identity_stages(result.stderr):
        print(stage, flush=True)
    return result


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
    root = Path(tempfile.mkdtemp(prefix="cifleet-win-runtime-")).resolve(strict=True)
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
        # Obtain a fresh inventory in the same hosted job immediately before
        # launching the candidate. The discovery process is read-only and
        # needs the runner's existing EDGEWEBDRIVER/PATH; the app still gets
        # only its original restricted environment.
        powershell = Path(env["SystemRoot"]) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        inventory_script = Path(__file__).with_name("windows-webview2-inventory.ps1").resolve(strict=True)
        inventory_result = subprocess.run(
            [str(powershell), "-NoProfile", "-NonInteractive",
             "-ExecutionPolicy", "RemoteSigned", "-File", str(inventory_script)],
            cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=45)
        inventory = read_evidence(
            inventory_result, "WEBVIEW2 INVENTORY: ",
            "PASS: read-only Windows inventory collected; runtime security remains unverified")
        print(inventory_result.stdout.strip(), flush=True)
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
                    identity = run_identity(
                        [str(powershell), "-NoProfile", "-NonInteractive",
                         "-ExecutionPolicy", "RemoteSigned", "-File", str(identity_script),
                         "-CandidatePid", str(child.pid), "-CandidatePath", str(binary),
                         "-ProfilePath", env["WEBVIEW2_USER_DATA_FOLDER"]],
                        root=root, env=check_env, timeout=35)
                    observed = read_evidence(identity, "WEBVIEW2 OBSERVED RUNTIME: ",
                                             "PASS: observed candidate WebView2 browser identity")
                    correlation = correlate_runtime(inventory, observed, child.pid)
                    print(identity.stdout.strip(), flush=True)
                    print("WEBVIEW2 CORRELATION:", json.dumps(correlation, sort_keys=True), flush=True)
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
