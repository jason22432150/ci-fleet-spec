#!/usr/bin/env python3
"""Disposable synthetic POSIX mode probe; never a Runner or live gate."""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile

# Numeric synthetic identities, not the actual cifleet account/group.
RUNNER_UID, RUNNER_GID = 65534, 65534
OUTSIDER_UID, OUTSIDER_GID = 65533, 65533
CHILD = r'''
import json, os, sys
root, role = sys.argv[1:]
result = {}
def test(name, action):
    try:
        action()
        result[name] = True
    except OSError:
        result[name] = False
def write(path):
    with open(path, "w") as f:
        f.write("synthetic")
test("root_list", lambda: os.listdir(root))
if role == "runner":
    test("config_write", lambda: write(root + "/.runner"))
    test("config_delete", lambda: os.unlink(root + "/.runner"))
    test("config_create", lambda: write(root + "/.credentials"))
    test("runtime_write", lambda: write(root + "/_work/probe"))
    test("payload_write", lambda: write(root + "/bin/pinned"))
    test("payload_chmod", lambda: os.chmod(root + "/bin/pinned", 0o644))
    test("payload_rename", lambda: os.rename(root + "/bin", root + "/bin-replaced"))
    test("payload_delete", lambda: os.unlink(root + "/bin/pinned"))
    test("top_level_payload_write", lambda: write(root + "/run.sh"))
    test("top_level_payload_delete", lambda: os.unlink(root + "/run.sh"))
    test("top_level_payload_replace", lambda: os.rename(root + "/_work/probe", root + "/run.sh"))
    test("externals_rename", lambda: os.rename(root + "/externals", root + "/externals-replaced"))
    test("unplanned_symlink", lambda: os.symlink("bin/pinned", root + "/alias"))
    if result["unplanned_symlink"]:
        test("alias_payload_write", lambda: write(root + "/alias"))
    else:
        result["alias_payload_write"] = None
    test("update_directory_create", lambda: os.mkdir(root + "/bin.synthetic-update"))
    test("ancestor_rename", lambda: os.rename(root, root + "-replaced"))
    test("unplanned_root_create", lambda: write(root + "/unexpected"))
else:
    test("payload_read", lambda: open(root + "/bin/pinned").close())
    test("runtime_write", lambda: write(root + "/_work/outsider"))
print(json.dumps(result, sort_keys=True))
'''


def child(root, role, uid, gid):
    p = subprocess.run(
        [sys.executable, "-I", "-c", CHILD, root, role],
        user=uid, group=gid, extra_groups=[],
        env={"PATH": "/usr/bin:/bin"}, cwd="/", stdin=subprocess.DEVNULL,
        capture_output=True, text=True, check=True, timeout=15,
    )
    return json.loads(p.stdout)


def probe(base, mode):
    root = os.path.join(base, format(mode, "o"))
    os.mkdir(root, 0o700)
    os.chown(root, 0, RUNNER_GID)
    for name in ("bin", "externals"):
        path = os.path.join(root, name)
        os.mkdir(path, 0o700)
        with open(os.path.join(path, "pinned"), "x") as f:
            f.write("fixed")
        os.chmod(os.path.join(path, "pinned"), 0o444)
        os.chmod(path, 0o555)
    script = os.path.join(root, "run.sh")
    with open(script, "x") as f:
        f.write("fixed")
    os.chmod(script, 0o555)
    for name in ("_diag", "_work"):
        path = os.path.join(root, name)
        os.mkdir(path, 0o700)
        os.chown(path, RUNNER_UID, RUNNER_GID)
        os.chmod(path, 0o700)
    path = os.path.join(root, ".runner")
    with open(path, "x"):
        pass
    os.chown(path, RUNNER_UID, RUNNER_GID)
    os.chmod(path, 0o600)
    os.chmod(root, mode)
    runner = child(root, "runner", RUNNER_UID, RUNNER_GID)
    outsider = child(root, "outsider", OUTSIDER_UID, OUTSIDER_GID)
    expected = {
        "root_list": True, "config_write": True,
        "config_delete": mode == 0o1770, "config_create": mode == 0o1770,
        "runtime_write": True, "payload_write": False, "payload_chmod": False,
        "payload_rename": False, "payload_delete": False, "ancestor_rename": False,
        "unplanned_root_create": mode == 0o1770,
        "top_level_payload_write": False, "top_level_payload_delete": False,
        "top_level_payload_replace": False, "externals_rename": False,
        "unplanned_symlink": mode == 0o1770, "alias_payload_write": False if mode == 0o1770 else None,
        "update_directory_create": mode == 0o1770,
    }
    payload_intact = True
    for relative, mode_expected in (("bin/pinned", 0o444), ("externals/pinned", 0o444), ("run.sh", 0o555)):
        path = os.path.join(root, relative)
        try:
            info = os.lstat(path)
            if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != mode_expected or info.st_uid != 0 or info.st_nlink != 1:
                payload_intact = False
            else:
                with open(path, "rb") as f:
                    payload_intact = payload_intact and f.read(6) == b"fixed"
        except OSError:
            payload_intact = False
    return {"mode": format(mode, "o"), "runner": runner, "outsider": outsider,
            "payload_intact": payload_intact,
            "expected_observation": payload_intact and runner == expected and outsider == {
                "root_list": False, "payload_read": False, "runtime_write": False}}


def main():
    if (sys.argv[1:] != ["--synthetic-only"] or sys.platform not in ("darwin", "linux")
            or os.getuid() != 0 or os.geteuid() != 0 or sys.version_info < (3, 9)):
        print("synthetic probe denied; requires root, POSIX host and Python 3.9+", file=sys.stderr)
        return 2
    base = tempfile.mkdtemp(prefix="cifleet-runtime-probe-", dir="/tmp")
    try:
        os.chmod(base, 0o755)
        results = [probe(base, mode) for mode in (0o550, 0o1770)]
        ok = all(r["expected_observation"] for r in results)
        print(json.dumps({"synthetic_only": True, "live_launch_enabled": False,
                          "platform": sys.platform, "results": results}, sort_keys=True))
        return 0 if ok else 1
    finally:
        # Only this fresh, credential-free synthetic tree. No existing stage.
        shutil.rmtree(base)


if __name__ == "__main__":
    sys.exit(main())
