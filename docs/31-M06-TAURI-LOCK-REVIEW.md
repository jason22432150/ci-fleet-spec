# M06-04A2 — Reviewed Rust lock and pinned Linux binary build

## Evidence

Main CI #154 (b9faac72d374b5dd9bf77d610e203c5cffdc7584; https://github.com/jason22432150/ci-fleet-spec/actions/runs/47290505546) passed all four jobs. Ubuntu 144897485153, Windows 144897485534, macOS 144897486085 each show 40 TestOfflineClient PASS lines, no Go FAIL/SKIP, modules verified. Dashboard 144897485996 succeeded. M06-03C offline acceptance complete, not authenticated cross-process or production IPC acceptance.

Draft PR #1 CI #155 (head a716464273e0522cb27bbb3f2ecb1d4404818fca; https://github.com/jason22432150/ci-fleet-spec/actions/runs/47291191143) passed all five jobs. Linux desktop job 144899732449 passed three static policy tests and cargo check with rustc/cargo 1.100.1. This was a type/compile check, not linked binary or WebView runtime acceptance.

## Exact lock provenance

Downloaded artifact 15820260895 from CI #155. ZIP SHA-256 matches upload log and artifact metadata: 2839c9c655e5813dce6d3c90b6da4b302d965e0685cb9c638bb79e852c161c88. ZIP contains only Cargo.lock (101507 bytes), SHA-256 bb80969d9618c7a3e1d4c78db852d7c66a2cef3b666afc0f98d1dec7b6caf8ac, Git blob SHA-1 cec80cc02e7a13ccc80d45eb632c02142c73981b. Parsed lock v4 has one local root (cifleet-desktop 0.0.1, tauri and tauri-build) plus 399 crates.io dependencies, every registry entry with 64 hexadecimal checksum characters. Direct versions Tauri 2.13.0 and tauri-build 2.8.0 match manifest. This validates identity and metadata, not independent advisories or package publisher trust.

The downloaded file is available in the development environment, but the GitHub connector cannot directly import local binary/text files as repository blobs. Do not manually reconstruct the 100 KB lock or generate a different graph. Until exact bytes are committed, the branch's Linux probe retrieves only the named lock from run 47291191143 using job-scoped read-only Actions permission, checks size and SHA-256 before consuming it, and emits numbered Base64 chunks of the verified nonsecret dependency metadata in CI logs for byte-preserving Git blob creation. No credential output, write token, automatic commit or repository mutation in CI. Remove artifact retrieval and chunk output once blob identity is verified and committed. Fail closed if artifact unavailable or bytes differ.

## New gate

Pin Rust toolchain 1.100.1 (minimal profile). Use the same locked React frontend and generate local temporary icon. Linux hosted CI now performs actual cargo build --locked, checks linked debug binary exists and is executable, verifies lock hash again and rejects tracked manifest/toolchain/lock changes. No binary upload, launch, installation or release. The new job is pending CI.

PR stays draft; main remains at last accepted native client commit until desktop candidate and committed lock are verified. Remaining: commit exact lock bytes, remove temporary import step, dependency advisory review, actual WebView testing, macOS/Windows build and runtime, native bridge/OS-authenticated IPC, and production service lifecycle. P00 NO-GO; no changes to user-owned host.
