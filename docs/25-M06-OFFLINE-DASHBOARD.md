# M06-02 — Offline Dashboard foundation

Status: implementation pending hosted CI; not a production dashboard. M06-01 passed CI #149 at bede74d70b2aa7a06e8774ad7d7c67796a6fcb99, run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47277218041. macOS job 144853789725, Ubuntu job 144853790046, Windows job 144853790103: all success. Raw logs confirm 15 TestStatus, 9 TestInspectCLI, and 10 TestSQLiteDriver PASS lines per platform, modules verified, no Go FAIL/SKIP.

## Design

The dashboard is an independent React + TypeScript static client under dashboard/. It imports only the aggregate JSON emitted by cifleet-inspect, maximum 64 KiB, strict UTF-8. It does not accept a raw SQLite database or checkpoint. No network request, persistent browser storage, credential access, shell, Controller connection or action control is implemented. Static assets use relative paths and a restrictive CSP. The app clears previous data on a new import and ignores superseded asynchronous reads. No input filename or underlying exception is rendered.

The status validator requires the v1 offline schema, known fields and lifecycle keys, bounded integer counts, matching total, aggregate lifecycle revision bounds, UTC timestamps with nanosecond ordering, unanchored relation and explicit false live/admission/release/cleanup flags. It reconstructs the whitelisted immutable aggregate. JSON parsing is structural, not authenticated; repeated keys follow JSON.parse semantics. The status does not attest its source, and the freshness flag describes the original CLI inspection only. Missing data is shown as unknown, not zero. The UI does not display historical Busy reservation counts as running Jobs. All controls are local import and clear; no mock live data.

## Build and verification

Direct dependencies are exact candidate versions in package.json (React, React DOM, TypeScript, React typings and esbuild-wasm); local npm registry DNS resolution failed, so installation/build has not been locally verified. Existing Go matrix unchanged; a separate Ubuntu hosted dashboard job bootstraps a candidate package-lock if absent, checks registry URL and SHA-512 integrity metadata, uses npm ci with lifecycle scripts disabled, runs TypeScript check, Node contract tests and static build. A successful job uploads the candidate lock only. This bootstrap is temporary: review and commit the generated lock, verify reproducible locked installation and dependencies/security before packaging. Registry integrity metadata is not a security audit. Node 24 major is selected for CI, exact Node/npm build versions are logged rather than pinned in this phase.

After lock review and CI acceptance, developers can use `cd dashboard` (select frontend workspace), `npm ci --ignore-scripts` (install the locked dependency tree without install scripts), `npm run check` (type-check), `npm test` (contract regressions) and `npm run build` (write dist static assets). Open dist/index.html in a browser to inspect a nonsecret aggregate status file; local-file browser CSP behavior still needs testing. Do not use sensitive production files.

## Remaining gates

Browser interaction/accessibility tests, actual static runtime smoke test, dependency lock review, security audit, Tauri integration, live API/authentication, and native service installation are not complete. No release or actual Runner launch. M06-03 management API remains next after dashboard build/lock acceptance; P00 NO-GO.
