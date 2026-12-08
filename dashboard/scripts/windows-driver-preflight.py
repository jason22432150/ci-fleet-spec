"""Hosted Windows driver identity and local TCP observation preflight.

No driver or debugger execution. Only harmless own IPv4/IPv6 loopback
sockets are opened; never connect to or print unrelated listeners.
"""
import ctypes as C
from ctypes import wintypes as W
import ipaddress
import json
import ntpath
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile
import time

SCRIPTS = Path(__file__).resolve().parent
life = runpy.run_path(str(SCRIPTS / "windows-native-lifecycle.py"))
require = life["require"]
IMAGE_VERSION = "20261129.326.1"
VERSION = "158.0.4370.45"
RUNTIME = (r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\158.0.4370.45\msedgewebview2.exe",
           "4699BF05EB100018AFB577DC4EE8EEFA4768B27BB44DA5FE4C82CA48542BAB59",
           "21CA9DD6DA7C57C3A599880D17317D7BDA31899C")
DRIVER = (r"C:\SeleniumWebDrivers\EdgeDriver\msedgedriver.exe",
          "9F6AFCBF52FDB0C3CAA377EFA9DAE27B2F7DA5059C55F1A2C242B199A1AE8F41",
          "36FA8A6E7CD287169DF9977FD4F2B45D01035866")


def verify_pins(inventory, image_version):
    require(image_version == IMAGE_VERSION, "Runner image version drift; review required")
    require(all(inventory.get(flag) is False for flag in (
        "actual_loaded_runtime_verified", "driver_provenance_approved",
        "driver_launched", "runtime_ipc_csp_verified")), "Unexpected inventory scope")
    for key, filename, pin in (
        ("runtime_candidates", "msedgewebview2.exe", RUNTIME),
        ("driver_candidates", "msedgedriver.exe", DRIVER),
    ):
        records = inventory.get(key)
        require(isinstance(records, list) and len(records) == 1,
                "Missing or ambiguous " + key)
        record = records[0]
        require(life["valid_file_evidence"](record, filename)
                and record.get("valid_microsoft_signature") is True,
                "Invalid signed " + key)
        require(ntpath.normcase(ntpath.normpath(record["path"])) == ntpath.normcase(pin[0])
                and record["version"] == VERSION
                and record["sha256"].upper() == pin[1]
                and record["signer_thumbprint"].upper() == pin[2],
                "Reviewed binary identity drift: " + key)
    return {"image_version": image_version, "version": VERSION,
            "reviewed_file_pins_matched": True, "driver_launched": False,
            "runtime_ipc_csp_verified": False}


class Tcp4(C.Structure):
    _fields_ = [(name, W.DWORD) for name in (
        "state", "local_addr", "local_port", "remote_addr", "remote_port", "pid")]


class Tcp6(C.Structure):
    _fields_ = [("local_addr", C.c_ubyte * 16), ("local_scope", W.DWORD),
                ("local_port", W.DWORD), ("remote_addr", C.c_ubyte * 16),
                ("remote_scope", W.DWORD), ("remote_port", W.DWORD),
                ("state", W.DWORD), ("pid", W.DWORD)]


def listeners():
    """Snapshot TCP IPv4 and IPv6 owner tables; no external network traffic."""
    fn = C.WinDLL("iphlpapi", use_last_error=True).GetExtendedTcpTable
    fn.argtypes = [C.c_void_p, C.POINTER(W.DWORD), W.BOOL, W.DWORD, C.c_int, W.DWORD]
    fn.restype = W.DWORD
    result = []
    for family, row_type in ((socket.AF_INET, Tcp4), (socket.AF_INET6, Tcp6)):
        size = W.DWORD()
        require(fn(None, C.byref(size), False, family, 3, 0) == 122,
                "TCP listener sizing failed")
        for _ in range(3):
            require(4 <= size.value <= 8 * 1024 * 1024, "Unexpected TCP table size")
            capacity = size.value
            data = C.create_string_buffer(capacity)
            status = fn(data, C.byref(size), False, family, 3, 0)
            if status == 122:
                continue
            require(status == 0, "TCP listener query failed")
            break
        else:
            raise RuntimeError("TCP table changed repeatedly")
        count = W.DWORD.from_buffer_copy(data, 0).value
        require(4 + count * C.sizeof(row_type) <= capacity, "Truncated TCP listener table")
        for index in range(count):
            row = row_type.from_buffer_copy(data, 4 + index * C.sizeof(row_type))
            require(row.state == 2, "Unexpected TCP state")
            address = (socket.inet_ntop(family, C.string_at(C.addressof(row) + 4, 4))
                       if family == socket.AF_INET else socket.inet_ntop(family, bytes(row.local_addr)))
            port = socket.ntohs(row.local_port & 0xffff)
            result.append((int(row.pid), address, port))
    return result


def verify_listeners(rows, owned_pids, expected):
    """Exact owned endpoints, with no foreign endpoint using their ports."""
    require(bool(owned_pids) and all(type(pid) is int and pid > 0 for pid in owned_pids),
            "Invalid owned PID set")
    require(bool(expected) and all(pid in owned_pids and address in ("127.0.0.1", "::1")
                                  and 0 < port <= 65535 for pid, address, port in expected),
            "Invalid expected loopback endpoints")
    require(len(set(expected)) == len(expected), "Duplicate expected endpoint")
    expected_ports = {port for _, _, port in expected}
    own = []
    for pid, address, port in rows:
        if pid in owned_pids:
            require(ipaddress.ip_address(address).is_loopback, "Non-loopback owned listener")
            own.append((pid, address, port))
        elif port in expected_ports:
            raise RuntimeError("Foreign listener on expected port")
    require(len(own) == len(expected) and set(own) == set(expected),
            "Missing, duplicate or unexpected owned listener")


def verify_probe_cleanup(rows, pid, ports):
    require(not any(owner == pid or port in ports for owner, _, port in rows),
            "Probe listener remains or port reused before cleanup verification")


def socket_probe():
    pid = os.getpid()
    require(not any(owner == pid for owner, _, _ in listeners()), "Unexpected baseline listener")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as v4, \
            socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as v6:
        v4.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        v6.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        v4.bind(("127.0.0.1", 0))
        v6.bind(("::1", 0))
        v4.listen(1)
        v6.listen(1)
        expected = [(pid, "127.0.0.1", v4.getsockname()[1]),
                    (pid, "::1", v6.getsockname()[1])]
        verify_listeners(listeners(), {pid}, expected)
        print("PASS: native IPv4/IPv6 loopback listener ownership", flush=True)
    ports = {row[2] for row in expected}
    deadline = time.monotonic() + 5
    while True:
        rows = listeners()
        if not any(owner == pid or port in ports for owner, _, port in rows):
            break
        require(time.monotonic() < deadline, "Probe listeners did not disappear")
        time.sleep(.1)
    verify_probe_cleanup(rows, pid, ports)
    print("PASS: native loopback probe listener cleanup", flush=True)


def main():
    require(sys.platform == "win32" and C.sizeof(C.c_void_p) == 8
            and os.environ.get("CI") == "true" and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("RUNNER_OS") == "Windows" and os.environ.get("RUNNER_ARCH") == "X64",
            "Official hosted Windows x64 only")
    require(len(sys.argv) == 1, "No external arguments accepted")
    require(C.sizeof(Tcp4) == 24 and C.sizeof(Tcp6) == 56, "Unexpected TCP row ABI")
    require(os.environ.get("ImageVersion") == IMAGE_VERSION, "Runner image drift; review required")
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    with tempfile.TemporaryDirectory(prefix="cifleet-driver-preflight-") as temp:
        result = subprocess.run(
            [str(powershell), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned",
             "-File", str(SCRIPTS / "windows-webview2-inventory.ps1")],
            cwd=temp, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=45)
        inventory = life["read_evidence"](result, "WEBVIEW2 INVENTORY: ",
            "PASS: read-only Windows inventory collected; runtime security remains unverified")
        print("DRIVER PREFLIGHT:", json.dumps(verify_pins(inventory, os.environ["ImageVersion"]),
                                             sort_keys=True), flush=True)
        socket_probe()
    require(not Path(temp).exists(), "Preflight temporary directory remains")
    print("PASS: reviewed driver pins and native TCP ownership; driver/debugger not launched", flush=True)


if __name__ == "__main__":
    main()
