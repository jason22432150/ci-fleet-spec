# M05-01 — Offline profile and shared host capacity

Status: preliminary implementation, CI pending. P00 live gate remains NO-GO. This independent pure-Go scheduler foundation is not acceptance of M02/M05, an Agent inventory or a real capacity reservation.

## Model

Build profile includes exact repository ID, OS/arch, OS version, required SDK names/versions and positive per-runner CPU millicores, memory MiB and disk MiB. No architecture conversion or SDK version inference. Only a native provider with explicit readiness is considered; other providers are not implemented. The repository trust flag is a future independently verified input, not authorization from this package.

Host and Agent budgets must be independently verified residual budgets, already accounting for all existing commitments (busy, provisioning, unknown, external load and safety headroom as applicable). Remaining slots are additional slots. Agent heartbeat/budget and host budget require nonfuture snapshots within explicit max age (up to five minutes); missing/unverified/stale values deny the candidate. Host ID is an externally verified physical grouping, not inferred from hostname/VM identity. Inventory provenance, disk topology, clock skew, snapshot coherence and reconciliation are future work. Host CPU/memory/disk and slot budgets conservatively shared across siblings, even when storage could be independent.

## Algorithm

Hard filters: known host and verified budget, online/non-draining, native readiness, power policy, exact repository scope/platform/version/required SDK, verified agent budget. Per-agent ceiling is min(host, agent) across resource ratios and slots. Rank by priority descending, individual capacity descending, then stable Agent ID ascending. Deduct shared host and pool residual budgets for each estimated allocation. Result sorted by Agent ID for deterministic reporting; individual available is before sibling competition, planned is the allocated estimate. Duplicate host/agent IDs and invalid request fail the whole plan. No input mutation, cloud fallback, OS probes, API calls, credentials, provisioning, or actual reservation.

This is a single-pool snapshot calculation, not transactional multi-pool scheduling; independent calls cannot be added together safely. Next implement a Controller-side atomic reservation ledger and freshness/inventory provenance; Agent must recheck capacity. 38 filter cases, five shared-capacity cases, extreme arithmetic test. No added dependencies/workflow. Hosted CI uses existing root Go test/race/vet.
