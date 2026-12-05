"""Read only proposed system group mappings on hosted macOS."""
import grp
import os
import sys

if sys.platform != "darwin" or os.environ.get("CI") != "true" or os.environ.get("GITHUB_ACTIONS") != "true":
    raise SystemExit("Hosted Darwin group observation only")

for name, gid in (("everyone", 12), ("localaccounts", 61)):
    try:
        by_name = grp.getgrnam(name)
        by_gid = grp.getgrgid(gid)
    except KeyError:
        raise SystemExit("Proposed group mapping unavailable") from None
    if by_name.gr_gid != gid or by_gid.gr_name != name or by_gid.gr_gid != gid:
        raise SystemExit("Proposed group mapping differs")
    print(f"PASS: hosted Darwin group mapping {name}={gid}", flush=True)
print("Observation only; no verified service identity or install authority", flush=True)
