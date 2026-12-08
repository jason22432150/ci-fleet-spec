"""Hosted-only actual candidate Job Object preflight, without debugging.

Separate from the mandatory two ordinary UIA cycles. No Driver, debug
environment, listener creation, production data or sandbox relaxation.
"""
import ctypes as C
from ctypes import wintypes as W
import json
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
    powershell = Path(env["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    require(powershell.is_file(), "System PowerShell unavailable")
    inventory_result = powershell_call(powershell, "windows-webview2-inventory.ps1",
                                       [], root, timeout=45)
    inventory = lifecycle["read_evidence"](
        inventory_result, "WEBVIEW2 INVENTORY: ",
        "PASS: read-only Windows inventory collected; runtime security remains unverified")
    job = checked(k.CreateJobObjectW(None, None), "CreateJobObjectW")
    pi = job_api["ProcessInfo"]()
    browser = None
    assigned = False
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
        require(k.ResumeThread(pi.hThread) == 1, "Unexpected suspend count")
        deadline = time.monotonic() + 60
        hwnd = None
        while time.monotonic() < deadline:
            require(k.WaitForSingleObject(pi.hProcess, 0) == job_api["WAIT_TIMEOUT"],
                    "Contained candidate exited before window")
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
        print(identity.stdout.strip(), flush=True)
        print("CONTAINED WEBVIEW2:", json.dumps({
            "candidate_pid": pi.dwProcessId, "browser_pid": browser_pid,
            "snapshot_member_count": len(members), "runtime_matched": correlation["runtime_matched"],
            "driver_launched": False, "debugger_enabled": False,
            "runtime_ipc_csp_verified": False}), flush=True)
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
        print("PASS: contained candidate normal close and empty Job Object", flush=True)
    finally:
        try:
            if pi.hProcess and not assigned and k.WaitForSingleObject(pi.hProcess, 0) == job_api["WAIT_TIMEOUT"]:
                checked(k.TerminateProcess(pi.hProcess, 19), "Terminate unassigned suspended candidate")
            checked(k.CloseHandle(job), "CloseHandle private job")
            for handle in (pi.hProcess, browser):
                if handle:
                    job_api["wait_exit"](k, handle)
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
    require(len(sys.argv) == 2, "Usage: windows-contained-lifecycle.py CANDIDATE")
    binary = Path(sys.argv[1]).resolve(strict=True)
    require(binary.is_file() and binary.name == "cifleet-desktop.exe"
            and any(part.startswith("cifleet-chrono-probe-") for part in binary.parts),
            "Expected isolated chrono candidate")
    require(C.sizeof(job_api["ExtendedLimits"]) == 144 and C.sizeof(job_api["StartupInfo"]) == 104,
            "Unexpected Windows x64 structure layout")
    root = Path(tempfile.mkdtemp(prefix="cifleet-contained-runtime-")).resolve(strict=True)
    try:
        experiment(binary, root)
    finally:
        lifecycle["cleanup_runtime"](root)
    require(not root.exists(), "Contained runtime directory remains")
    print("PASS: real candidate containment and cleanup; Driver/debugger and IPC/CSP untested", flush=True)


if __name__ == "__main__":
    main()
