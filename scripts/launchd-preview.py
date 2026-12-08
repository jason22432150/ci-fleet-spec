"""Non-installable launchd design previews. No host discovery or writes.

Fixed role identifiers are proposed names, not provisioned identities.
Only serialize disabled preview property lists to a caller-owned stream.
"""
import argparse
import plistlib
import sys

BASE = "/Library/Application Support/CI-Fleet/service-preview"
ROLES = {
    "controller": ("_cifleetctl", "_cifleetctl"),
    "agent": ("_cifleetagent", "_cifleetagent"),
}

def preview(role):
    if role not in ROLES:
        raise ValueError("unsupported preview role")
    user, group = ROLES[role]
    return {
        "Label": "com.cifleet.preview." + role,
        "ProgramArguments": [BASE + "/unimplemented/" + role],
        "UserName": user,
        "GroupName": group,
        "WorkingDirectory": BASE + "/unimplemented/" + role + "-state",
        "Umask": 0o077,
        "Disabled": True,
        "RunAtLoad": False,
        "KeepAlive": False,
    }

def encode(role):
    return plistlib.dumps(preview(role), fmt=plistlib.FMT_XML, sort_keys=True)

def validate(role, raw):
    # Compare exact canonical bytes, so duplicate keys, extra triggers,
    # bool/int coercion and arbitrary executable arguments cannot be accepted.
    if type(raw) is not bytes or raw != encode(role):
        raise ValueError("invalid launchd preview")
    return plistlib.loads(raw)

def main():
    parser = argparse.ArgumentParser(description="Print a non-installable disabled launchd preview")
    parser.add_argument("role", choices=sorted(ROLES))
    args = parser.parse_args()
    sys.stdout.buffer.write(encode(args.role))

if __name__ == "__main__":
    main()
