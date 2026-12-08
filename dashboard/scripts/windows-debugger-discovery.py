"""Hosted-only WebView2 debugger discovery; no driver or session.

A separate disposable candidate, isolated profile and Job Object.
No WebSocket connection, script evaluation, external network or policy edits.
"""
import ctypes as C
from ctypes import wintypes as W
import json
import hashlib
import http.client
import ntpath
from urllib.parse import urlsplit
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time

SCRIPTS = Path(__file__).resolve().parent
job_api = runpy.run_path(str(SCRIPTS / "windows-synthetic-job-object.py"))
lifecycle = runpy.run_path(str(SCRIPTS / "windows-native-lifecycle.py"))
require = job_api["require"]
checked = job_api["checked"]
pre = runpy.run_path(str(SCRIPTS / "windows-driver-preflight.py"))
driver_probe = runpy.run_path(str(SCRIPTS / "windows-driver-isolated.py"))
DEBUG_ARGS = "--remote-debugging-port=0 --remote-debugging-address=127.0.0.1"
ALLOWED_URLS = ("http://tauri.localhost/", "http://tauri.localhost/index.html")


def check_policy():
    import winreg
    # Read only. Any WebView2 policy overrides are a NO-GO; do not modify
    # configuration, even if a policy would allow the test.
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for view in (winreg.KEY_WOW64_32KEY, winreg.KEY_WOW64_64KEY):
            access = winreg.KEY_READ | view
            try:
                key = winreg.OpenKey(hive, r"Software\Policies\Microsoft\Edge\WebView2", 0, access)
            except FileNotFoundError:
                pass
            else:
                with key:
                    subkeys, values, _ = winreg.QueryInfoKey(key)
                    require(subkeys == 0 and values == 0, "Unexpected WebView2 policy override")
            try:
                key = winreg.OpenKey(hive, r"Software\Policies\Microsoft\Edge", 0, access)
            except FileNotFoundError:
                continue
            with key:
                for name in ("RemoteDebuggingAllowed", "DeveloperToolsAvailability"):
                    try:
                        winreg.QueryValueEx(key, name)
                    except FileNotFoundError:
                        continue
                    raise RuntimeError("Unexpected Edge debug policy")
    require(not any(name.upper().startswith("WEBVIEW2_") for name in os.environ),
            "Unexpected inherited WebView2 override")


def validate_debug_listeners(rows, members, browser_pid):
    require(browser_pid in members and len(members) >= 2, "Invalid browser membership")
    own = [row for row in rows if row[0] in members]
    require(bool(own) and all(pid == browser_pid and address in ("127.0.0.1", "::1")
                             for pid, address, _ in own), "Unexpected debugger listener")
    ports = {row[2] for row in own}
    require(len(ports) == 1, "Multiple debugger ports")
    port = next(iter(ports))
    expected = [(browser_pid, "127.0.0.1", port)]
    if (browser_pid, "::1", port) in own:
        expected.append((browser_pid, "::1", port))
    pre["verify_listeners"](rows, members, expected)
    return port


def validate_target(status, body, port):
    require(status == 200 and len(body) <= 65536, "Invalid debugger response")
    try:
        targets = json.loads(body)
        require(isinstance(targets, list) and len(targets) == 1, "Debugger target not unique")
        target = targets[0]
        require(isinstance(target, dict) and target.get("type") == "page"
                and target.get("url") in ALLOWED_URLS, "Unexpected debugger target")
        target_id = target.get("id")
        require(isinstance(target_id, str) and 1 <= len(target_id) <= 128
                and all(c in "0123456789abcdefABCDEF-" for c in target_id),
                "Invalid debugger target ID")
        ws = urlsplit(target.get("webSocketDebuggerUrl", ""))
        require(ws.scheme == "ws" and ws.hostname in ("127.0.0.1", "::1", "localhost")
                and ws.port == port and ws.username is None and ws.password is None
                and not ws.query and not ws.fragment and ws.path == "/devtools/page/" + target_id,
                "Unexpected debugger WebSocket address")
    except (ValueError, TypeError, AttributeError):
        raise RuntimeError("Malformed debugger target response") from None
    # Do not return or print target ID, WebSocket URL or response payload.
    return True


def get_targets(port):
    require(0 < port <= 65535, "Invalid debugger port")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request("GET", "/json/list", headers={"Connection": "close"})
        with conn.getresponse() as response:
            validate_target(response.status, response.read(65537), port)
    finally:
        conn.close()


def verify_cleanup(rows, pids, ports):
    require(not any(pid in pids or port in ports for pid, _, port in rows),
            "Debugger listener remains or port reused")


def check_cleanup(pids, ports):
    deadline = time.monotonic() + 5
    while True:
        rows = pre["listeners"]()
        if not any(pid in pids or port in ports for pid, _, port in rows):
            return
        require(time.monotonic() < deadline, "Debugger listeners did not disappear")
        time.sleep(.1)



class MemberList(C.Structure):
    _fields_ = [("assigned", W.DWORD), ("listed", W.DWORD),
                ("pids", C.c_size_t * 256)]


def member_ids(k, job):
    value = MemberList()
    checked(k.QueryInformationJobObject(job, 3, C.byref(value), C.sizeof(value), None),
            "QueryInformationJobObject process IDs")
    require(value.assigned == value.listed and value.listed <= 256,
            "Incomplete job member list")
    pids = list(value.pids[:value.listed])
    require(len(set(pids)) == len(pids) and all(0 < pid < 2**32 for pid in pids),
            "Invalid job member IDs")
    return pids


def child_environment(root):
    env = {key: os.environ[key] for key in (
        "SystemRoot", "WINDIR", "SystemDrive", "COMSPEC", "ProgramFiles",
        "ProgramFiles(x86)", "CommonProgramFiles", "CommonProgramFiles(x86)",
        "ProgramData", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS")
        if key in os.environ}
    require("SystemRoot" in env, "Missing Windows system root")
    env["PATH"] = str(Path(env["SystemRoot"]) / "System32") + ";" + env["SystemRoot"]
    for name, part in (("USERPROFILE", "home"), ("APPDATA", "roaming"),
                       ("LOCALAPPDATA", "local"), ("TEMP", "tmp"), ("TMP", "tmp"),
                       ("WEBVIEW2_USER_DATA_FOLDER", "webview")):
        directory = root / part
        directory.mkdir(exist_ok=True)
        env[name] = str(directory)
    return env


def powershell_call(powershell, script, args, root, env=None, timeout=40):
    return subprocess.run(
        [str(powershell), "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
         "RemoteSigned", "-File", str(SCRIPTS / script), *args],
        cwd=root, env=env, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=timeout)


def experiment(binary, root):
    k = job_api["api"]()
    u, callback = lifecycle["api"]()
    env = child_environment(root)
    check_policy()
    env["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"] = DEBUG_ARGS
    powershell = Path(env["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    require(powershell.is_file(), "System PowerShell unavailable")
    inventory_result = powershell_call(powershell, "windows-webview2-inventory.ps1",
                                       [], root, timeout=45)
    inventory = lifecycle["read_evidence"](
        inventory_result, "WEBVIEW2 INVENTORY: ",
        "PASS: read-only Windows inventory collected; runtime security remains unverified")
    pre["verify_pins"](inventory, os.environ.get("ImageVersion"))
    digest = hashlib.sha256(binary.read_bytes()).digest()
    job = checked(k.CreateJobObjectW(None, None), "CreateJobObjectW")
    pi = job_api["ProcessInfo"]()
    browser = None
    assigned = False
    seen_members = set()
    seen_ports = set()
    try:
        flags = W.DWORD()
        checked(k.GetHandleInformation(job, C.byref(flags)), "GetHandleInformation")
        require(not flags.value & 1, "Inheritable job handle")
        limits = job_api["ExtendedLimits"]()
        limits.BasicLimitInformation.LimitFlags = job_api["KILL_ON_JOB_CLOSE"]
        checked(k.SetInformationJobObject(job, 9, C.byref(limits), C.sizeof(limits)),
                "SetInformationJobObject")
        actual = job_api["ExtendedLimits"]()
        checked(k.QueryInformationJobObject(job, 9, C.byref(actual), C.sizeof(actual), None),
                "QueryInformationJobObject limits")
        require(actual.BasicLimitInformation.LimitFlags == job_api["KILL_ON_JOB_CLOSE"],
                "Unexpected job limits or breakaway")
        require(not job_api["in_job"](k, k.GetCurrentProcess(), job), "Controller in private job")
        startup = job_api["StartupInfo"]()
        startup.cb = C.sizeof(startup)
        command = C.create_unicode_buffer(subprocess.list2cmdline([str(binary)]))
        block = C.create_unicode_buffer("\0".join(
            key + "=" + value for key, value in sorted(env.items(), key=lambda item: item[0].upper())
        ) + "\0\0")
        checked(k.CreateProcessW(str(binary), command, None, None, False,
                                 job_api["CREATE_SUSPENDED"] | job_api["CREATE_UNICODE_ENVIRONMENT"],
                                 C.cast(block, C.c_void_p), str(root),
                                 C.byref(startup), C.byref(pi)), "CreateProcessW suspended")
        checked(k.AssignProcessToJobObject(job, pi.hProcess), "AssignProcessToJobObject")
        assigned = True
        require(job_api["in_job"](k, pi.hProcess, job)
                and member_ids(k, job) == [pi.dwProcessId],
                "Candidate not sole initial member before resume")
        seen_members.add(pi.dwProcessId)
        require(hashlib.sha256(binary.read_bytes()).digest() == digest, "Candidate identity changed")
        require(k.ResumeThread(pi.hThread) == 1, "Unexpected suspend count")
        deadline = time.monotonic() + 60
        hwnd = None
        while time.monotonic() < deadline:
            require(k.WaitForSingleObject(pi.hProcess, 0) == job_api["WAIT_TIMEOUT"],
                    "Contained candidate exited before window")
            current = set(member_ids(k, job))
            seen_members.update(current)
            own = [row for row in pre["listeners"]() if row[0] in current]
            seen_ports.update(row[2] for row in own)
            require(all(row[1] in ("127.0.0.1", "::1") for row in own)
                    and len(seen_ports) <= 1, "Unexpected early listener")
            matches = lifecycle["windows"](u, callback, pi.dwProcessId)
            exact = [handle for handle, title in matches if title == lifecycle["TITLE"]]
            if exact:
                require(len(exact) == len(matches) == 1, "Unexpected candidate window")
                hwnd = exact[0]
                break
            time.sleep(.25)
        require(hwnd is not None, "Contained candidate window unavailable")
        owner = W.DWORD()
        require(u.GetWindowThreadProcessId(hwnd, C.byref(owner)) and owner.value == pi.dwProcessId,
                "Window ownership mismatch")
        check_env = dict(env, CI="true", GITHUB_ACTIONS="true")
        inspection = powershell_call(powershell, "windows-native-webview-uia.ps1",
                                    ["-ProcessId", str(pi.dwProcessId), "-WindowHandle", str(hwnd)],
                                    root, check_env)
        lifecycle["verify_inspection"](inspection)
        identity = lifecycle["run_identity"](
            [str(powershell), "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
             "RemoteSigned", "-File", str(SCRIPTS / "windows-webview2-observed-runtime.ps1"),
             "-CandidatePid", str(pi.dwProcessId), "-CandidatePath", str(binary),
             "-ProfilePath", env["WEBVIEW2_USER_DATA_FOLDER"]],
            root=root, env=check_env, timeout=35)
        observed = lifecycle["read_evidence"](identity, "WEBVIEW2 OBSERVED RUNTIME: ",
                                              "PASS: observed candidate WebView2 browser identity")
        correlation = lifecycle["correlate_runtime"](inventory, observed, pi.dwProcessId)
        browser_pid = observed["browser_pid"]
        browser = checked(k.OpenProcess(0x100000 | 0x1000, False, browser_pid),
                          "OpenProcess observed WebView2 browser")
        require(job_api["in_job"](k, browser, job), "Observed WebView2 browser outside private job")
        members = member_ids(k, job)
        require(pi.dwProcessId in members and browser_pid in members
                and os.getpid() not in members, "Expected runtime job members missing")
        require(k.WaitForSingleObject(browser, 0) == job_api["WAIT_TIMEOUT"]
                and k.WaitForSingleObject(pi.hProcess, 0) == job_api["WAIT_TIMEOUT"],
                "Observed processes no longer running")
        require(ntpath.normcase(driver_probe["image_path"](k, browser)) ==
                ntpath.normcase(pre["RUNTIME"][0]), "Unexpected running browser image")
        require(correlation["runtime_matched"] is True and
                correlation["compatible_signed_driver_count"] == 1, "Runtime pin correlation failed")
        seen_members.update(members)
        rows = pre["listeners"]()
        seen_ports.update(row[2] for row in rows if row[0] in seen_members)
        port = validate_debug_listeners(rows, set(members), browser_pid)
        require(seen_ports == {port}, "Debugger port changed")
        get_targets(port)
        current = set(member_ids(k, job))
        seen_members.update(current)
        require(job_api["in_job"](k, browser, job)
                and k.WaitForSingleObject(browser, 0) == job_api["WAIT_TIMEOUT"]
                and k.WaitForSingleObject(pi.hProcess, 0) == job_api["WAIT_TIMEOUT"],
                "Browser or candidate identity changed")
        require(validate_debug_listeners(pre["listeners"](), current, browser_pid) == port,
                "Debugger listener changed")
        print("DEBUGGER DISCOVERY:", json.dumps({
            "runtime_matched": True, "loopback_owner_verified": True,
            "unique_offline_target": True, "driver_launched": False,
            "websocket_connected": False, "runtime_ipc_csp_verified": False}), flush=True)
        require(u.GetWindowThreadProcessId(hwnd, C.byref(owner)) and owner.value == pi.dwProcessId,
                "Window ownership changed before close")
        require(u.PostMessageW(hwnd, 0x0010, 0, 0), "WM_CLOSE failed")
        require(job_api["wait_exit"](k, pi.hProcess) == 0, "Contained candidate normal close failed")
        job_api["wait_exit"](k, browser)
        deadline = time.monotonic() + 15
        while job_api["accounting"](k, job).ActiveProcesses and time.monotonic() < deadline:
            time.sleep(.1)
        require(job_api["accounting"](k, job).ActiveProcesses == 0 and not member_ids(k, job),
                "Job not empty after normal close")
        check_cleanup(seen_members, seen_ports)
        require(hashlib.sha256(binary.read_bytes()).digest() == digest, "Candidate executable changed")
        print("PASS: debugger candidate normal close and empty Job Object", flush=True)
    finally:
        try:
            if pi.hProcess and not assigned and k.WaitForSingleObject(pi.hProcess, 0) == job_api["WAIT_TIMEOUT"]:
                checked(k.TerminateProcess(pi.hProcess, 19), "Terminate unassigned suspended candidate")
            try:
                if assigned:
                    seen_members.update(member_ids(k, job))
                    seen_ports.update(port for pid, _, port in pre["listeners"]()
                                      if pid in seen_members)
            finally:
                checked(k.CloseHandle(job), "CloseHandle private job")
            for handle in (pi.hProcess, browser):
                if handle:
                    job_api["wait_exit"](k, handle)
            check_cleanup(seen_members, seen_ports)
        finally:
            for handle in (browser, pi.hThread, pi.hProcess):
                if handle:
                    checked(k.CloseHandle(handle), "CloseHandle owned process/thread")


def main():
    require(sys.platform == "win32" and C.sizeof(C.c_void_p) == 8
            and os.environ.get("CI") == "true" and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("RUNNER_OS") == "Windows" and os.environ.get("RUNNER_ARCH") == "X64",
            "Official hosted Windows x64 only")
    require(len(sys.argv) == 2, "Usage: windows-debugger-discovery.py CANDIDATE")
    binary = Path(sys.argv[1]).resolve(strict=True)
    require(binary.is_file() and binary.name == "cifleet-desktop.exe"
            and any(part.startswith("cifleet-chrono-probe-") for part in binary.parts),
            "Expected isolated chrono candidate")
    require(C.sizeof(job_api["ExtendedLimits"]) == 144 and C.sizeof(job_api["StartupInfo"]) == 104
            and C.sizeof(pre["Tcp4"]) == 24 and C.sizeof(pre["Tcp6"]) == 56,
            "Unexpected Windows x64 structure layout")
    require(os.environ.get("ImageVersion") == pre["IMAGE_VERSION"], "Runner image drift")
    root = Path(tempfile.mkdtemp(prefix="cifleet-debugger-discovery-")).resolve(strict=True)
    try:
        experiment(binary, root)
    finally:
        lifecycle["cleanup_runtime"](root)
    require(not root.exists(), "Contained runtime directory remains")
    print("PASS: isolated debugger discovery and cleanup; no Driver attach or IPC/CSP acceptance", flush=True)


if __name__ == "__main__":
    main()
