# M04-01 — Offline hybrid routing policy foundation

Status: preliminary implementation, CI pending; P00 live gate remains NO-GO. This independent pure-Go slice is advanced in parallel with the unresolved P00 trust decision, not a declaration that P00/M01–M03 or M04 are accepted. No workflow modification, GitHub API request, capacity reservation, live Runner or paid fallback.

## Contract

internal/routing.Evaluate accepts an externally verified original hosted OS/architecture, literal label, per-platform policies, and review evidence. It returns a planning disposition and a fixed reason. Policy precedence is job > workflow > repository > global. Unset inherits; absent policy preserves the existing workflow without claiming it is safe. An invalid selected mode or unknown platform/label requires review rather than guessing. Cloud Only preserves the verified original hosted label; Local Only never falls back to cloud. Safety disable, private nonfork scope, explicit trust and authorization, reviewed commit, migration approval, compatible profile and provider readiness are all mandatory before a local review candidate. A candidate is NOT launch authorization or YAML migration. Evidence flags need independent provenance before integration. No current hosted label matrix is inferred from a string; support for literal multi-label, expression, matrix, reusable workflow, service/container semantics and YAML parsing is not implemented.

First personal-use scenario: macOS arm64 Local Only, Linux amd64 and Windows amd64 Cloud Only; Intel macOS remains a distinct platform, with no silent architecture substitution. If local is unavailable, report blocked, not hosted. Cloud Only does not imply zero GitHub cost or dispatch a new run.

26 table-driven tests; existing hosted CI covers this package via go test -v -race ./... and go vet ./.... No new workflow or dependencies. Next offline tasks: verified profile inventory / capacity planning, then preview-only migration parsing. Real Native credential lifecycle and explicit live decision remain separately blocked. 


## CI #137 and M05-01 offline capacity foundation
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47237955169 at 783242ee6ee7a630622131b1f8cd89aa46fe50eb: Ubuntu 144721786788, Windows 144721786967, macOS 144721786990 success; raw logs confirm 26 routing subcases plus parent on each platform, all modules verified, no Go FAIL/SKIP. Added internal/capacity profile and deterministic single-pool shared physical host budget estimate with strict compatibility, verified freshness, trust/readiness/power gates, CPU/RAM/disk/slot limits, priority and stable tie-break. Tests pending; no actual reservations or providers, no host changes, no new workflow/dependencies. See docs/13-M05-OFFLINE-CAPACITY.md. P00 remains NO-GO; not milestone acceptance.
