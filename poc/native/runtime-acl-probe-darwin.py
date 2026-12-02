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
from contextlib import contextmanager


class ProbeFailure(Exception):
    pass


@contextmanager
def phase(name):
    try:
        yield
    except ProbeFailure:
        raise
    except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        details = {"phase": name, "error_type": type(exc).__name__}
        if isinstance(exc, OSError):
            details["errno"] = exc.errno
        if isinstance(exc, subprocess.CalledProcessError):
            details["returncode"] = exc.returncode
            # Only classify fixed diagnostic phrases; never print raw stderr.
            stderr = exc.stderr or b""
            if isinstance(stderr, bytes):
                stderr = stderr.decode("utf-8", errors="replace")
            lower = stderr.lower()
            for phrase, reason in (("invalid permission", "invalid_permission"),
                                   ("invalid acl", "invalid_acl"),
                                   ("illegal option", "illegal_option"),
                                   ("operation not permitted", "operation_not_permitted"),
                                   ("permission denied", "permission_denied"),
                                   ("no such file", "not_found"),
                                   ("invalid argument", "invalid_argument"),
                                   ("unable to resolve", "identity_resolution"),
                                   ("fixture_uid_gid_mismatch", "fixture_uid_gid_mismatch"),
                                   ("fixture_group_resolution_invalid", "fixture_group_resolution_invalid"),
                                   ("fixture_group_policy_denied", "fixture_group_policy_denied")):
                if phrase in lower:
                    details["reason"] = reason
                    break
            if details.get("reason") == "fixture_group_policy_denied":
                # Accept only the exact bounded numeric diagnostic frame
                # produced by our fixed synthetic subprocess.
                for line in stderr.splitlines():
                    if len(line) > 1024 or not line.startswith('{"unexpected_group_ids":'):
                        continue
                    try:
                        frame = json.loads(line)
                    except ValueError:
                        continue
                    ids = frame.get("unexpected_group_ids") if isinstance(frame, dict) else None
                    if (set(frame) == {"unexpected_group_ids"} if isinstance(frame, dict) else False) and isinstance(ids, list) and len(ids) <= 64 and all(type(g) is int and 0 <= g <= 4294967295 for g in ids):
                        details["unexpected_group_ids"] = ids
        raise ProbeFailure(json.dumps(details, sort_keys=True)) from None

CHILD = r'''
import grp, json, os, subprocess, sys
root, role, uid, gid, policy = sys.argv[1:]
uid, gid = int(uid), int(gid)
if (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (uid, uid, gid, gid):
    print("fixture_uid_gid_mismatch", file=sys.stderr)
    raise SystemExit(2)
# Darwin getgroups can include directory-service memberships even after
# setgroups([]). These known ambient memberships are tolerated only in
# the disposable hosted fixture, not a production Runner identity policy.
# Require BOTH the expected name and numeric ID; never grant any ACL to
# these groups or accept an arbitrary group merely because of its ID.
allowed = {gid}
for name, expected_gid in (("everyone", 12), ("localaccounts", 61),
                           ("_lpoperator", 100), ("com.apple.sharepoint.group.1", 701)):
    try:
        group_id = grp.getgrnam(name).gr_gid
    except KeyError:
        continue
    if group_id != expected_gid:
        print("fixture_group_resolution_invalid", file=sys.stderr)
        raise SystemExit(2)
    allowed.add(group_id)
observed = set(os.getgroups())
if 0 in observed or observed - allowed:
    print("fixture_group_policy_denied", file=sys.stderr)
    # Only numeric synthetic identity metadata; parent validates this frame.
    print(json.dumps({"unexpected_group_ids": sorted(observed - allowed)}), file=sys.stderr)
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
configs = (".runner", ".credentials", ".credentials_rsaparams")
def read_synthetic(path):
    with open(path, "rb") as f:
        if f.read(10) != b"synthetic":
            raise OSError("synthetic content mismatch")
test("root_list", lambda: os.listdir(root))
test("payload_read", lambda: read(p("bin/pinned")))
if role == "actor":
    if policy == "one_shot":
        # Write/read all placeholders before removing any, as a synthetic
        # model of initial config consumption and final ephemeral cleanup.
        for name in configs:
            test("write_" + name, lambda: write(p(name)))
            test("read_" + name, lambda: read_synthetic(p(name)))
        for name in configs:
            test("delete_" + name, lambda: os.unlink(p(name)))
            test("recreate_" + name, lambda: create(p(name)))
        test("diag_write", lambda: create(p("_diag/probe")))
        # Pinned upstream v2.338.2 stages its update in _work/_update
        # before attempting to copy versioned directories to Runner root.
        # No download, archive, official Runner or external script here.
        test("update_staging_create", lambda: os.mkdir(p("_work/_update")))
        test("update_staging_write", lambda: create(p("_work/_update/placeholder")))
        test("update_bin_create", lambda: os.mkdir(p("bin.synthetic-version")))
        test("update_externals_create", lambda: os.mkdir(p("externals.synthetic-version")))
        test("update_flag_create", lambda: create(p("update.finished")))
        test("migrated_settings_create", lambda: create(p(".runner_migrated")))
        test("migrated_credentials_create", lambda: create(p(".credentials_migrated")))
        # A writable work directory is NOT an execution sandbox. Demonstrate
        # only an inert fixed shell script, no network or service credentials.
        def shell_marker():
            script = p("_work/synthetic-update.sh")
            with open(script, "x", encoding="ascii") as f:
                # CHILD is raw Python source; avoid a double-escaped newline.
                f.write("printf '%s' 'synthetic-marker'" + chr(10))
            try:
                proc = subprocess.run(["/bin/sh", script], cwd=root,
                                      env={"PATH": "/usr/bin:/bin"}, stdin=subprocess.DEVNULL,
                                      capture_output=True, timeout=5, check=False)
            except subprocess.TimeoutExpired:
                result["work_script_status"] = "timeout"
                raise OSError("synthetic marker timeout") from None
            except OSError:
                result["work_script_status"] = "spawn_failed"
                raise
            if proc.returncode != 0:
                result["work_script_status"] = "nonzero_exit"
                raise OSError("synthetic marker nonzero exit")
            if proc.stdout != b"synthetic-marker":
                result["work_script_status"] = "output_mismatch"
                raise OSError("synthetic marker mismatch")
            result["work_script_status"] = "matched"
        result["work_script_status"] = "setup_failed"
        test("work_script_execution", shell_marker)
    else:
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
    if policy == "one_shot":
        for name in configs[1:]:
            test("read_" + name, lambda: read(p(name)))
        test("diag_write", lambda: create(p("_diag/outsider")))
    test("unexpected_create", lambda: create(p("outsider")))
print(json.dumps(result, sort_keys=True))
'''

def acl(path, operation, rule=None):
    args = ["/bin/chmod", operation]
    if rule is not None:
        args.append(rule)
    with phase("acl_remove" if operation == "-N" else "acl_add"):
        subprocess.run(args + [path], check=True, capture_output=True, timeout=10,
                       env={"PATH": "/usr/bin:/bin"}, cwd="/", stdin=subprocess.DEVNULL)

def child(root, role, account, policy):
    proc = subprocess.run(
        [sys.executable, "-I", "-c", CHILD, root, role,
         str(account.pw_uid), str(account.pw_gid), policy],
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
    configs = (".runner", ".credentials", ".credentials_rsaparams") if label == "one_shot" else (".runner",)
    for name in configs:
        config = os.path.join(root, name)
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
    # Observe outsider denial while the precreated config still exists.
    # Otherwise successful actor cleanup could produce a false negative test.
    with phase("outsider_child"):
        o = child(root, "outsider", outsider, label)
    with phase("actor_child"):
        a = child(root, "actor", actor, label)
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
    expected_outsider = {"root_list": False, "payload_read": False, "runtime_write": False,
                         "config_read": False, "unexpected_create": False}
    if label == "one_shot":
        expected_outsider.update({"read_" + name: False for name in configs[1:]})
        expected_outsider["diag_write"] = False
    baseline = (
        intact and a["root_list"] and a["payload_read"]
        and a["runtime_write"] and all(a[k] is False for k in protected_denials)
        and a["alias_payload_write"] is not True and o == expected_outsider
    )
    if label == "one_shot":
        # Verify absence independently as root after the child exits. Neither
        # observed success nor absence alone is enough to pass this fixture.
        absent = all(not os.path.lexists(os.path.join(root, name)) for name in configs)
        config_cycle = all(a["write_" + name] is True and a["read_" + name] is True
                           and a["delete_" + name] is True and a["recreate_" + name] is False
                           for name in configs)
        no_extra = not a["unexpected_file"] and not a["unexpected_symlink"]
        update_root_denied = all(a[k] is False for k in (
            "update_bin_create", "update_externals_create", "update_flag_create",
            "migrated_settings_create", "migrated_credentials_create"))
        update_staging_writable = a["update_staging_create"] and a["update_staging_write"]
        # These are independent observations. Passing the expected boundary
        # test explicitly does NOT assert that self-update is contained.
        work_execution_observed = a["work_script_execution"]
        # Exact root entry set: no extra names even if an operation reported
        # failure. _work and _diag remain deliberately writable.
        exact_root = set(os.listdir(root)) == {"bin", "externals", "run.sh", "_work", "_diag"}
        return {"policy": label, "actor": a, "outsider": o, "payload_intact": intact,
                "config_placeholders_absent": absent, "exact_root_entries": exact_root,
                "one_shot_config_cycle_observed": config_cycle,
                "update_root_creation_denied": update_root_denied,
                "update_staging_writable": update_staging_writable,
                "work_script_execution_observed": work_execution_observed,
                "unplanned_root_entry_observed": not no_extra,
                "synthetic_baseline_pass": baseline and absent and exact_root and config_cycle
                                           and no_extra and a["diag_write"]
                                           and update_root_denied and update_staging_writable
                                           and work_execution_observed and a["work_script_status"] == "matched"}
    baseline = baseline and a["config_write"]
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
    with phase("fixture_identity_lookup"):
        actor, outsider = pwd.getpwnam("daemon"), pwd.getpwnam("_www")
    with phase("fixture_identity_validation"):
        if (actor.pw_uid <= 0 or outsider.pw_uid <= 0 or actor.pw_uid == outsider.pw_uid
                or actor.pw_gid != 1 or outsider.pw_gid != 70):
            raise RuntimeError("distinct nonroot fixture identities required")
    with phase("fixture_base_create"):
        base = tempfile.mkdtemp(prefix="cifleet-acl-probe-", dir="/private/tmp")
    try:
        with phase("fixture_base_permissions"):
            acl(base, "-N")
            os.chmod(base, 0o755)
        with phase("precreated_only"):
            strict = probe(base, "precreated_only", False, actor, outsider)
        with phase("file_create"):
            permissive = probe(base, "file_create", True, actor, outsider)
        with phase("one_shot"):
            one_shot = probe(base, "one_shot", False, actor, outsider)
        results = [strict, permissive, one_shot]
        print(json.dumps({"synthetic_only": True, "live_launch_enabled": False,
                          "platform": sys.platform, "results": results}, sort_keys=True))
        return 0 if all(r["synthetic_baseline_pass"] for r in results) else 1
    finally:
        with phase("fixture_cleanup"):
            shutil.rmtree(base)

if __name__ == "__main__":
    try:
        sys.exit(main())
    except ProbeFailure as exc:
        print("Darwin ACL probe failed; no acceptance: " + str(exc), file=sys.stderr)
        sys.exit(1)
    except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError):
        print("Darwin ACL probe failed outside classified phase; no acceptance", file=sys.stderr)
        sys.exit(1)
