# M06-01 — Offline management status and CLI

Status: implementation pending hosted CI. See docs/23-M05-OFFLINE-ACCEPTANCE.md for M05 evidence and live blockers.

The PRD requires CLI/headless and desktop management, host/agent status, and a GUI independent from background services. Begin with a dependency-free Go read-only status schema and a standalone diagnostic command. No daemon or GUI is claimed.

## CLI

Build from the repository root (Go 1.23+):

    go build -o cifleet-inspect ./cmd/cifleet-inspect

This compiles only the offline diagnostic binary. It does not install a service, start an Agent, access GitHub or open a database. On Windows use an explicit .exe output name.

Inspect a previously obtained nonsecret canonical checkpoint payload, with the known generation and durable revision:

    ./cifleet-inspect checkpoint-status --generation GENERATION --revision REVISION < checkpoint.json

Replace the placeholders with the exact independently known values. Input is the raw canonical checkpoint payload, not a SQLite file, a StoredCheckpoint wrapper or pretty-printed JSON. No exporter or production database access is added by this phase. The input is bounded to 32 MiB and must end at EOF. No network, subprocess or configuration mutation. Exit 0 emits schema-versioned aggregate JSON; 1 is a safe generic input/status/output failure; 2 is invalid CLI usage. Errors omit input, paths, arguments and underlying errors.

The shared internal/management model validates the payload and durable revision using existing checkpoint/recovery validators. It returns historical counts of host, agent, pool and reservation records by lifecycle, timestamps, revision and checkpoint-age indicator. Counts are reservation records, not jobs or runner instances. Recovery relation is always unanchored: no external trusted anchor is supplied. SnapshotWithinMaxAge describes checkpoint timestamp only, never actual host freshness. LiveStatusKnown, AdmissionAllowed, ReleaseAllowed and CleanupAllowed always false. No identifiers, raw checkpoint, secrets, or live capacity are emitted. Aggregate status and times can still be operationally sensitive; not a public API.

## Tests and boundaries

Tests cover all seven lifecycle states, stale and invalid checkpoints, aggregate identity omission, malformed/oversized input, CLI usage and IO failures. Existing hosted Go race tests and vet cover the new packages. No dependency/workflow changes. No actual native hardware status, service management, REST/WS, Tauri or React build yet. Next M06-02: read-only Dashboard data presentation, clearly mark unavailable live data; production service installation and authenticated management remain gated. P00 NO-GO.
