"""Hosted-only synthetic Windows Job Object lifecycle probe.

No browser, driver, debug endpoint, network, production data or host policy.
Only the exact fixture processes created by this probe may be terminated.
"""
import ctypes as C
from ctypes import wintypes as W
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

KILL_ON_JOB_CLOSE = 0x2000
EXTENDED_LIMITS = 9
CREATE_SUSPENDED = 0x4
CREATE_UNICODE_ENVIRONMENT = 0x400
WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 258


class Accounting(C.Structure):
    _fields_ = [(name, C.c_longlong) for name in (
        "TotalUserTime", "TotalKernelTime", "ThisPeriodTotalUserTime", "ThisPeriodTotalKernelTime"
    )] + [(name, W.DWORD) for name in (
        "TotalPageFaultCount", "TotalProcesses", "ActiveProcesses", "TotalTerminatedProcesses"
    )]


class BasicLimits(C.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", C.c_longlong),
        ("PerJobUserTimeLimit", C.c_longlong),
        ("LimitFlags", W.DWORD),
        ("MinimumWorkingSetSize", C.c_size_t),
        ("MaximumWorkingSetSize", C.c_size_t),
        ("ActiveProcessLimit", W.DWORD),
        ("Affinity", C.c_size_t),
        ("PriorityClass", W.DWORD),
        ("SchedulingClass", W.DWORD),
    ]


class IoCounters(C.Structure):
    _fields_ = [(name, C.c_ulonglong) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class ExtendedLimits(C.Structure):
    _fields_ = [
        ("BasicLimitInformation", BasicLimits), ("IoInfo", IoCounters),
        ("ProcessMemoryLimit", C.c_size_t), ("JobMemoryLimit", C.c_size_t),
        ("PeakProcessMemoryUsed", C.c_size_t), ("PeakJobMemoryUsed", C.c_size_t),
    ]


class StartupInfo(C.Structure):
    _fields_ = [
        ("cb", W.DWORD), ("lpReserved", W.LPWSTR), ("lpDesktop", W.LPWSTR),
        ("lpTitle", W.LPWSTR),
        *[(name, W.DWORD) for name in ("dwX", "dwY", "dwXSize", "dwYSize",
                                      "dwXCountChars", "dwYCountChars",
                                      "dwFillAttribute", "dwFlags")],
        ("wShowWindow", W.WORD), ("cbReserved2", W.WORD),
        ("lpReserved2", C.c_void_p), ("hStdInput", W.HANDLE),
        ("hStdOutput", W.HANDLE), ("hStdError", W.HANDLE),
    ]


class ProcessInfo(C.Structure):
    _fields_ = [("hProcess", W.HANDLE), ("hThread", W.HANDLE),
                ("dwProcessId", W.DWORD), ("dwThreadId", W.DWORD)]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def checked(value, operation):
    if not value:
        raise OSError(C.get_last_error(), operation)
    return value


def api():
    k = C.WinDLL("kernel32", use_last_error=True)
    signatures = {
        "CreateJobObjectW": (W.HANDLE, [C.c_void_p, W.LPCWSTR]),
        "SetInformationJobObject": (W.BOOL, [W.HANDLE, C.c_int, C.c_void_p, W.DWORD]),
        "QueryInformationJobObject": (W.BOOL, [W.HANDLE, C.c_int, C.c_void_p,
                                              W.DWORD, C.POINTER(W.DWORD)]),
        "GetHandleInformation": (W.BOOL, [W.HANDLE, C.POINTER(W.DWORD)]),
        "GetCurrentProcess": (W.HANDLE, []),
        "CreateProcessW": (W.BOOL, [W.LPCWSTR, W.LPWSTR, C.c_void_p, C.c_void_p,
                                   W.BOOL, W.DWORD, C.c_void_p, W.LPCWSTR,
                                   C.POINTER(StartupInfo), C.POINTER(ProcessInfo)]),
        "AssignProcessToJobObject": (W.BOOL, [W.HANDLE, W.HANDLE]),
        "IsProcessInJob": (W.BOOL, [W.HANDLE, W.HANDLE, C.POINTER(W.BOOL)]),
        "ResumeThread": (W.DWORD, [W.HANDLE]),
        "OpenProcess": (W.HANDLE, [W.DWORD, W.BOOL, W.DWORD]),
        "WaitForSingleObject": (W.DWORD, [W.HANDLE, W.DWORD]),
        "GetExitCodeProcess": (W.BOOL, [W.HANDLE, C.POINTER(W.DWORD)]),
        "TerminateProcess": (W.BOOL, [W.HANDLE, W.UINT]),
        "CloseHandle": (W.BOOL, [W.HANDLE]),
    }
    for name, (result, arguments) in signatures.items():
        f = getattr(k, name)
        f.restype, f.argtypes = result, arguments
    return k


def in_job(k, process, job):
    answer = W.BOOL()
    checked(k.IsProcessInJob(process, job, C.byref(answer)), "IsProcessInJob")
    return bool(answer.value)


def accounting(k, job):
    value = Accounting()
    checked(k.QueryInformationJobObject(job, 1, C.byref(value), C.sizeof(value), None),
            "QueryInformationJobObject accounting")
    return value


def validate_completion(root, forced, parent_code, descendant_code, elapsed):
    require(elapsed < 40, "Fixture exited too close to its independent timeout")
    markers = tuple((root / name).exists() for name in ("stop", "child.normal", "parent.normal"))
    if forced:
        # KILL_ON_JOB_CLOSE promises termination, not a particular exit code.
        # The two exact handles were running before closing the last job
        # handle and signaled afterwards, well before the fixture timeout.
        require(markers == (False, False, False), "Forced case reached normal completion")
    else:
        require(markers == (True, True, True) and parent_code == descendant_code == 0,
                "Normal completion evidence missing or nonzero exit")


def wait_exit(k, process):
    require(k.WaitForSingleObject(process, 10000) == WAIT_OBJECT_0,
            "Fixture process did not exit")
    code = W.DWORD()
    checked(k.GetExitCodeProcess(process, C.byref(code)), "GetExitCodeProcess")
    return code.value


# The fixture is intentionally finite even if the supervisor fails before
# assigning a job. It has no network or app/driver imports.
GRANDCHILD = """
from pathlib import Path
import time
end = time.monotonic() + 45
while not Path('stop').exists() and time.monotonic() < end:
    time.sleep(.05)
if not Path('stop').exists():
    raise SystemExit(17)
Path('child.normal').touch(exist_ok=False)
raise SystemExit(0)
"""
CHILD = """
from pathlib import Path
import subprocess, sys
p = subprocess.Popen([sys.executable, '-I', '-S', '-c', %r],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, close_fds=True)
Path('pid.tmp').write_text(str(p.pid), encoding='ascii')
Path('pid.tmp').replace('pid')
code = p.wait(timeout=50)
if code == 0 and Path('stop').exists() and Path('child.normal').exists():
    Path('parent.normal').touch(exist_ok=False)
raise SystemExit(code)
""" % GRANDCHILD


def minimal_env(root):
    env = {key: os.environ[key] for key in ("SystemRoot", "WINDIR", "SystemDrive")
           if key in os.environ}
    require("SystemRoot" in env, "Missing Windows system root")
    env.update(TEMP=str(root), TMP=str(root), USERPROFILE=str(root),
               APPDATA=str(root), LOCALAPPDATA=str(root),
               PATH=str(Path(env["SystemRoot"]) / "System32"))
    block = "\0".join(key + "=" + value for key, value in
                       sorted(env.items(), key=lambda item: item[0].upper())) + "\0\0"
    return C.create_unicode_buffer(block)


def cycle(k, exe, root, forced):
    job = checked(k.CreateJobObjectW(None, None), "CreateJobObjectW")
    pi = ProcessInfo()
    descendant = None
    assigned = False
    try:
        flags = W.DWORD()
        checked(k.GetHandleInformation(job, C.byref(flags)), "GetHandleInformation")
        require(not flags.value & 1, "Job handle is inheritable")
        limits = ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = KILL_ON_JOB_CLOSE
        checked(k.SetInformationJobObject(job, EXTENDED_LIMITS, C.byref(limits),
                                          C.sizeof(limits)), "SetInformationJobObject")
        actual = ExtendedLimits()
        checked(k.QueryInformationJobObject(job, EXTENDED_LIMITS, C.byref(actual),
                                            C.sizeof(actual), None), "QueryInformationJobObject")
        require(actual.BasicLimitInformation.LimitFlags == KILL_ON_JOB_CLOSE,
                "Unexpected job limit or breakaway policy")
        startup = StartupInfo()
        startup.cb = C.sizeof(startup)
        command = C.create_unicode_buffer(subprocess.list2cmdline(
            [str(exe), "-I", "-S", "-c", CHILD]))
        env = minimal_env(root)
        checked(k.CreateProcessW(str(exe), command, None, None, False,
                                 CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                                 C.cast(env, C.c_void_p), str(root),
                                 C.byref(startup), C.byref(pi)), "CreateProcessW")
        require(not (root / "pid").exists(), "Fixture ran before assignment")
        checked(k.AssignProcessToJobObject(job, pi.hProcess), "AssignProcessToJobObject")
        assigned = True
        require(in_job(k, pi.hProcess, job), "Parent not in private job")
        require(not in_job(k, k.GetCurrentProcess(), job), "Controller belongs to private job")
        require(accounting(k, job).ActiveProcesses == 1, "Unexpected initial job members")
        started = time.monotonic()
        require(k.ResumeThread(pi.hThread) == 1, "Unexpected thread suspension count")

        deadline = time.monotonic() + 12
        pid_file = root / "pid"
        while not pid_file.exists() and time.monotonic() < deadline:
            require(k.WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT,
                    "Fixture exited before descendant evidence")
            time.sleep(.05)
        require(pid_file.is_file(), "Missing descendant evidence")
        raw = pid_file.read_text(encoding="ascii")
        require(raw.isdecimal() and 0 < int(raw) < 2**32
                and int(raw) != pi.dwProcessId, "Invalid fixture descendant PID")
        descendant = checked(k.OpenProcess(0x100000 | 0x1000, False, int(raw)), "OpenProcess")
        require(in_job(k, descendant, job), "Descendant did not inherit private job")
        require(k.WaitForSingleObject(descendant, 0) == WAIT_TIMEOUT,
                "Descendant not running")
        require(k.WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT,
                "Parent not running")
        members = accounting(k, job)
        require(members.ActiveProcesses == 2 and members.TotalProcesses == 2,
                "Unexpected synthetic job membership")
        require(not any((root / name).exists() for name in ("stop", "child.normal", "parent.normal")),
                "Unexpected completion marker before release")
        if forced:
            checked(k.CloseHandle(job), "CloseHandle job")
            job = None
            parent_code = wait_exit(k, pi.hProcess)
            descendant_code = wait_exit(k, descendant)
            validate_completion(root, True, parent_code, descendant_code, time.monotonic() - started)
            print(f"Forced cleanup exit codes: parent={parent_code}, descendant={descendant_code}", flush=True)
            print("PASS: synthetic Job Object forced parent/descendant cleanup", flush=True)
        else:
            (root / "stop").touch(exist_ok=False)
            parent_code = wait_exit(k, pi.hProcess)
            descendant_code = wait_exit(k, descendant)
            validate_completion(root, False, parent_code, descendant_code, time.monotonic() - started)
            deadline = time.monotonic() + 3
            while accounting(k, job).ActiveProcesses != 0 and time.monotonic() < deadline:
                time.sleep(.05)
            require(accounting(k, job).ActiveProcesses == 0, "Normal job not empty")
            print("PASS: synthetic Job Object normal parent/descendant exit", flush=True)
    finally:
        try:
            # If assignment failed the only uncontained process is our own
            # still-suspended child. Never terminate by executable name/PID.
            if pi.hProcess and not assigned and k.WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT:
                checked(k.TerminateProcess(pi.hProcess, 19), "Terminate unassigned fixture")
            if job:
                checked(k.CloseHandle(job), "CloseHandle cleanup job")
            if pi.hProcess:
                wait_exit(k, pi.hProcess)
            if descendant:
                wait_exit(k, descendant)
        finally:
            for handle in (descendant, pi.hThread, pi.hProcess):
                if handle:
                    checked(k.CloseHandle(handle), "CloseHandle fixture")


def main():
    require(sys.platform == "win32" and C.sizeof(C.c_void_p) == 8
            and os.environ.get("CI") == "true"
            and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("RUNNER_OS") == "Windows"
            and os.environ.get("RUNNER_ARCH") == "X64", "Hosted Windows x64 CI only")
    require(len(sys.argv) == 1, "No external executable arguments accepted")
    require(C.sizeof(ExtendedLimits) == 144 and C.sizeof(StartupInfo) == 104,
            "Unexpected Windows x64 structure layout")
    exe = Path(sys.executable).resolve(strict=True)
    require(exe.is_file() and exe.name.lower() == "python.exe", "Unexpected Python fixture interpreter")
    k = api()
    with tempfile.TemporaryDirectory(prefix="cifleet-synthetic-job-") as directory:
        root = Path(directory)
        for forced in (False, True):
            subdir = root / ("forced" if forced else "normal")
            subdir.mkdir()
            cycle(k, exe, subdir, forced)
    require(not root.exists(), "Synthetic temporary directory remains")
    print("PASS: synthetic containment only; driver/debugger not launched", flush=True)


if __name__ == "__main__":
    main()
