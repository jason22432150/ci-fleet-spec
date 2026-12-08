"""Driver-only hosted Windows smoke. No WebDriver session or browser attach."""
import ctypes as C
from ctypes import wintypes as W
import hashlib
import http.client
import json
import ntpath
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time

SCRIPTS = Path(__file__).resolve().parent
pre = runpy.run_path(str(SCRIPTS / "windows-driver-preflight.py"))
contained = runpy.run_path(str(SCRIPTS / "windows-contained-lifecycle.py"))
job_api = contained["job_api"]
require = pre["require"]
checked = job_api["checked"]


def validate_endpoints(rows, pid):
    own = [row for row in rows if row[0] == pid]
    require(bool(own), "Driver listener missing")
    ports = {row[2] for row in own}
    require(len(ports) == 1, "Driver has multiple listener ports")
    port = next(iter(ports))
    expected = [(pid, "127.0.0.1", port), (pid, "::1", port)]
    pre["verify_listeners"](rows, {pid}, expected)
    return port


def validate_status(status, body):
    require(status == 200 and len(body) <= 65536, "Unexpected driver status response")
    result = json.loads(body)
    require(isinstance(result, dict) and isinstance(result.get("value"), dict)
            and result["value"].get("ready") is True, "Driver not ready")
    require("sessionId" not in result and "sessionId" not in result["value"],
            "Unexpected session evidence")


def http_get(port, path):
    require(path in ("/status", "/shutdown") and 0 < port <= 65535,
            "Unexpected HTTP target")
    # Direct numeric loopback connection: no proxy, DNS, redirect or session.
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request("GET", path, headers={"Connection": "close"})
        with conn.getresponse() as response:
            return response.status, response.read(65537)
    finally:
        conn.close()


def image_path(k, process):
    fn = k.QueryFullProcessImageNameW
    fn.argtypes = [W.HANDLE, W.DWORD, W.LPWSTR, C.POINTER(W.DWORD)]
    fn.restype = W.BOOL
    size = W.DWORD(32768)
    output = C.create_unicode_buffer(size.value)
    checked(fn(process, 0, output, C.byref(size)), "QueryFullProcessImageNameW")
    return output.value


def ensure_process(k, job, pi, driver):
    require(job_api["in_job"](k, pi.hProcess, job)
            and contained["member_ids"](k, job) == [pi.dwProcessId]
            and k.WaitForSingleObject(pi.hProcess, 0) == job_api["WAIT_TIMEOUT"],
            "Driver not sole running job member")
    require(ntpath.normcase(ntpath.normpath(image_path(k, pi.hProcess))) ==
            ntpath.normcase(str(driver)), "Unexpected running driver image")


def run_driver(root, driver):
    k = job_api["api"]()
    env = contained["child_environment"](root)
    env.pop("WEBVIEW2_USER_DATA_FOLDER")
    env["MSEDGEDRIVER_TELEMETRY_OPTOUT"] = "1"
    job = checked(k.CreateJobObjectW(None, None), "CreateJobObjectW")
    pi = job_api["ProcessInfo"]()
    assigned = False
    observed_ports = set()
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
                "QueryInformationJobObject")
        require(actual.BasicLimitInformation.LimitFlags == job_api["KILL_ON_JOB_CLOSE"],
                "Unexpected job policy")
        require(not job_api["in_job"](k, k.GetCurrentProcess(), job), "Controller in job")
        startup = job_api["StartupInfo"]()
        startup.cb = C.sizeof(startup)
        # Do not pass allowed-ips or any remote flag; Chromium's implementation
        # enables remote binding when that switch is present. Edge is verified
        # by its actual listener table, never by its startup text alone.
        command = C.create_unicode_buffer(subprocess.list2cmdline([str(driver), "--port=0"]))
        block = C.create_unicode_buffer("\0".join(
            key + "=" + value for key, value in sorted(env.items(), key=lambda item: item[0].upper())
        ) + "\0\0")
        require(hashlib.sha256(driver.read_bytes()).hexdigest().upper() == pre["DRIVER"][1],
                "Driver changed immediately before launch")
        checked(k.CreateProcessW(str(driver), command, None, None, False,
                                 job_api["CREATE_SUSPENDED"] | job_api["CREATE_UNICODE_ENVIRONMENT"],
                                 C.cast(block, C.c_void_p), str(root),
                                 C.byref(startup), C.byref(pi)), "CreateProcessW suspended")
        checked(k.AssignProcessToJobObject(job, pi.hProcess), "AssignProcessToJobObject")
        assigned = True
        ensure_process(k, job, pi, driver)
        require(k.ResumeThread(pi.hThread) == 1, "Unexpected suspend count")
        deadline = time.monotonic() + 15
        port = None
        while time.monotonic() < deadline:
            ensure_process(k, job, pi, driver)
            rows = pre["listeners"]()
            own = [row for row in rows if row[0] == pi.dwProcessId]
            observed_ports.update(row[2] for row in own)
            require(all(row[1] in ("127.0.0.1", "::1") for row in own),
                    "Non-loopback driver listener")
            require(len(own) <= 2 and len(observed_ports) <= 1,
                    "Unexpected driver endpoints")
            if len(own) == 2:
                port = validate_endpoints(rows, pi.dwProcessId)
                break
            time.sleep(.05)
        require(port is not None, "Driver dual-stack listener not verified")
        ensure_process(k, job, pi, driver)
        require(validate_endpoints(pre["listeners"](), pi.dwProcessId) == port,
                "Driver listener changed")
        status, body = http_get(port, "/status")
        validate_status(status, body)
        ensure_process(k, job, pi, driver)
        require(validate_endpoints(pre["listeners"](), pi.dwProcessId) == port,
                "Driver listener changed after status")
        print("PASS: isolated EdgeDriver loopback status; no session requested", flush=True)
        status, body = http_get(port, "/shutdown")
        require(status == 200 and len(body) <= 65536, "Driver shutdown not accepted")
        require(job_api["wait_exit"](k, pi.hProcess) == 0, "Driver normal exit failed")
        require(job_api["accounting"](k, job).ActiveProcesses == 0
                and not contained["member_ids"](k, job), "Driver job not empty")
        pre["verify_probe_cleanup"](pre["listeners"](), pi.dwProcessId, observed_ports)
        require(hashlib.sha256(driver.read_bytes()).hexdigest().upper() == pre["DRIVER"][1],
                "Driver file changed during experiment")
        print("PASS: isolated EdgeDriver normal exit zero and listener cleanup", flush=True)
    finally:
        try:
            if pi.hProcess and not assigned and k.WaitForSingleObject(pi.hProcess, 0) == job_api["WAIT_TIMEOUT"]:
                checked(k.TerminateProcess(pi.hProcess, 19), "Terminate unassigned suspended driver")
            checked(k.CloseHandle(job), "CloseHandle private job")
            if pi.hProcess:
                job_api["wait_exit"](k, pi.hProcess)
                pre["verify_probe_cleanup"](pre["listeners"](), pi.dwProcessId, observed_ports)
        finally:
            for handle in (pi.hThread, pi.hProcess):
                if handle:
                    checked(k.CloseHandle(handle), "CloseHandle owned handle")


def main():
    require(sys.platform == "win32" and C.sizeof(C.c_void_p) == 8
            and os.environ.get("CI") == "true" and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("RUNNER_OS") == "Windows" and os.environ.get("RUNNER_ARCH") == "X64",
            "Official hosted Windows x64 only")
    require(len(sys.argv) == 1, "No external driver arguments")
    require(os.environ.get("ImageVersion") == pre["IMAGE_VERSION"], "Runner image drift")
    require(C.sizeof(job_api["ExtendedLimits"]) == 144 and C.sizeof(job_api["StartupInfo"]) == 104
            and C.sizeof(pre["Tcp4"]) == 24 and C.sizeof(pre["Tcp6"]) == 56,
            "Unexpected Windows ABI")
    driver = Path(pre["DRIVER"][0]).resolve(strict=True)
    require(driver.is_file() and ntpath.normcase(str(driver)) == ntpath.normcase(pre["DRIVER"][0]),
            "Reviewed driver path changed")
    root = Path(tempfile.mkdtemp(prefix="cifleet-driver-only-")).resolve(strict=True)
    try:
        powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        result = contained["powershell_call"](powershell, "windows-webview2-inventory.ps1",
                                              [], root, timeout=45)
        inventory = pre["life"]["read_evidence"](result, "WEBVIEW2 INVENTORY: ",
            "PASS: read-only Windows inventory collected; runtime security remains unverified")
        pre["verify_pins"](inventory, os.environ["ImageVersion"])
        run_driver(root, driver)
    finally:
        pre["life"]["cleanup_runtime"](root)
    require(not root.exists(), "Driver temporary directory remains")
    print("PASS: Driver-only isolation smoke; no browser attach or IPC/CSP acceptance", flush=True)


if __name__ == "__main__":
    main()
