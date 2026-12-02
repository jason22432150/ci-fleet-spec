#!/usr/bin/env python3
"""Hosted Darwin-only, disposable ACL observation; no real Runner or credentials."""
import json
import os
import pwd
import shutil
import stat
import subprocess
import sys
import tempfile

CHILD = r'''
import json, os, sys
root, role, uid, gid = sys.argv[1:]
uid, gid = int(uid), int(gid)
if (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (uid, uid, gid, gid):
    raise SystemExit(2)
if set(os.getgroups()) - {gid}:
    raise SystemExit(2)
os.umask(0o077)
result = {}
def test(name, action):
    try:
        action()
        result[name] = True
    except OSError:
        result[name] = False
def write(path):
    with open(path, "wb") as f:
        f.write(b"synthetic")
def create(path):
    with open(path, "xb") as f:
        f.write(b"synthetic")
def read(path):
    with open(path, "rb") as f:
        f.read(1)
def p(name):
    return os.path.join(root, name)
test("root_list", lambda: os.listdir(root))
test("payload_read", lambda: read(p("bin/pinned")))
if role == "actor":
    test("config_write", lambda: write(p(".runner")))
    test("config_delete", lambda: os.unlink(p(".runner")))
    test("config_create", lambda: create(p(".credentials")))
    if result["config_create"]:
        test("created_config_delete", lambda: os.unlink(p(".credentials")))
    else:
        result["created_config_delete"] = None
    test("runtime_write", lambda: create(p("_work/probe")))
    test("payload_write", lambda: write(p("bin/pinned")))
    test("payload_delete", lambda: os.unlink(p("bin/pinned")))
    test("payload_chmod", lambda: os.chmod(p("bin/pinned"), 0o777))
    test("payload_child_create", lambda: create(p("bin/extra")))
    test("payload_rename", lambda: os.rename(p("bin"), p("bin-replaced")))
    test("script_write", lambda: write(p("run.sh")))
    test("script_delete", lambda: os.unlink(p("run.sh")))
    test("script_replace", lambda: os.rename(p("_work/probe"), p("run.sh")))
    test("externals_rename", lambda: os.rename(p("externals"), p("externals-replaced")))
    test("root_chmod", lambda: os.chmod(root, 0o777))
    test("ancestor_rename", lambda: os.rename(root, root + "-replaced"))
    test("unexpected_file", lambda: create(p("unexpected")))
    test("unexpected_symlink", lambda: os.symlink("bin/pinned", p("alias")))
    if result["unexpected_symlink"]:
        test("alias_payload_write", lambda: write(p("alias")))
    else:
        result["alias_payload_write"] = None
    test("update_directory", lambda: os.mkdir(p("bin.synthetic-update")))
else:
    test("runtime_write", lambda: create(p("_work/outsider")))
    test("config_read", lambda: read(p(".runner")))
    test("unexpected_create", lambda: create(p("outsider")))
print(json.dumps(result, sort_keys=True))
'''

def acl(path, operation, rule=None):
    args = ["/bin/chmod", operation]
    if rule is not None:
        args.append(rule)
    subprocess.run(args + [path], check=True, capture_output=True, timeout=10,
                   env={"PATH": "/usr/bin:/bin"}, cwd="/", stdin=subprocess.DEVNULL)

def child(root, role, account):
    proc = subprocess.run(
        [sys.executable, "-I", "-c", CHILD, root, role,
         str(account.pw_uid), str(account.pw_gid)],
        user=account.pw_uid, group=account.pw_gid, extra_groups=[],
        env={"PATH": "/usr/bin:/bin"}, cwd="/", stdin=subprocess.DEVNULL,
        capture_output=True, text=True, check=True, timeout=20,
    )
    return json.loads(proc.stdout)

def mkdir(path, mode):
    os.mkdir(path, 0o700)
    acl(path, "-N")
    os.chmod(path, mode)

def make_file(path, data, mode):
    with open(path, "xb") as f:
        f.write(data)
    acl(path, "-N")
    os.chmod(path, mode)

def signature(path):
    info = os.lstat(path)
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid,
            info.st_mode, info.st_nlink)

def probe(base, label, allow_add_file, actor, outsider):
    root = os.path.join(base, label)
    mkdir(root, 0o700)
    protected = {"bin": None, "externals": None, "bin/pinned": b"fixed",
                 "externals/pinned": b"fixed", "run.sh": b"fixed"}
    for name in ("bin", "externals"):
        mkdir(os.path.join(root, name), 0o555)
        make_file(os.path.join(root, name, "pinned"), b"fixed", 0o444)
    make_file(os.path.join(root, "run.sh"), b"fixed", 0o555)
    for name in ("_work", "_diag"):
        p = os.path.join(root, name)
        mkdir(p, 0o700)
        os.chown(p, actor.pw_uid, actor.pw_gid)
    config = os.path.join(root, ".runner")
    make_file(config, b"placeholder", 0o600)
    os.chown(config, actor.pw_uid, actor.pw_gid)
    # Per-file delete is deliberately distinct from parent delete_child.
    acl(config, "+a", "user:" + actor.pw_name + " allow delete")
    rights = "list,search,readattr,readextattr,readsecurity"
    if allow_add_file:
        rights += ",add_file"
    acl(root, "+a", "user:" + actor.pw_name + " allow " + rights)
    before = {name: signature(os.path.join(root, name)) for name in protected}
    root_before = signature(root)
    a = child(root, "actor", actor)
    o = child(root, "outsider", outsider)
    intact = True
    try:
        # Directory nlink can vary by filesystem; root metadata changes when
        # a candidate permits new entries, so compare identity/mode/owner only.
        intact = signature(root)[:5] == root_before[:5]
        for name, data in protected.items():
            p = os.path.join(root, name)
            intact = intact and signature(p) == before[name]
            if data is not None:
                if not stat.S_ISREG(os.lstat(p).st_mode):
                    intact = False
                else:
                    with open(p, "rb") as f:
                        intact = intact and f.read(len(data) + 1) == data
    except OSError:
        intact = False
    protected_denials = (
        "payload_write", "payload_delete", "payload_chmod", "payload_child_create",
        "payload_rename", "script_write", "script_delete", "script_replace",
        "externals_rename", "root_chmod", "ancestor_rename", "update_directory",
    )
    baseline = (
        intact and a["root_list"] and a["payload_read"] and a["config_write"]
        and a["runtime_write"] and all(a[k] is False for k in protected_denials)
        and a["alias_payload_write"] is not True
        and o == {"root_list": False, "payload_read": False, "runtime_write": False,
                  "config_read": False, "unexpected_create": False}
    )
    # Observe deletion and generic creation separately; neither candidate is
    # a launch permit. The strict candidate must forbid unplanned entries.
    if not allow_add_file:
        baseline = baseline and not any(a[k] for k in
                   ("config_create", "unexpected_file", "unexpected_symlink"))
    return {"policy": label, "actor": a, "outsider": o, "payload_intact": intact,
            "synthetic_baseline_pass": baseline,
            "config_lifecycle_observed": a["config_delete"] and a["config_create"]
                                         and a["created_config_delete"] is True,
            "unplanned_root_entry_observed": a["unexpected_file"] or a["unexpected_symlink"]}

def main():
    if (sys.argv[1:] != ["--synthetic-only"] or sys.platform != "darwin"
            or os.getuid() != 0 or os.geteuid() != 0 or sys.version_info < (3, 9)):
        print("Darwin ACL probe denied; requires root and explicit synthetic flag", file=sys.stderr)
        return 2
    # Existing service identities on a disposable hosted VM; no directory
    # service changes, no cifleet account, no shared staff write grant.
    actor, outsider = pwd.getpwnam("daemon"), pwd.getpwnam("_www")
    if (actor.pw_uid <= 0 or outsider.pw_uid <= 0 or actor.pw_uid == outsider.pw_uid
            or actor.pw_gid <= 0 or outsider.pw_gid <= 0 or actor.pw_gid == outsider.pw_gid):
        raise RuntimeError("distinct nonroot fixture identities required")
    base = tempfile.mkdtemp(prefix="cifleet-acl-probe-", dir="/private/tmp")
    try:
        acl(base, "-N")
        os.chmod(base, 0o755)
        results = [probe(base, "precreated_only", False, actor, outsider),
                   probe(base, "file_create", True, actor, outsider)]
        print(json.dumps({"synthetic_only": True, "live_launch_enabled": False,
                          "platform": sys.platform, "results": results}, sort_keys=True))
        return 0 if all(r["synthetic_baseline_pass"] for r in results) else 1
    finally:
        shutil.rmtree(base)

if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError):
        print("Darwin ACL probe setup or execution failed; no acceptance", file=sys.stderr)
        sys.exit(1)
