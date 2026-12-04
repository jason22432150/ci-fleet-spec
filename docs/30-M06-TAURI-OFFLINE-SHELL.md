# M06-04A — Offline Tauri desktop shell (compile candidate)

Base: b9faac72d374b5dd9bf77d610e203c5cffdc7584, CI #154 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47290505546. The native client CI was still running when this independent branch was started. Do not merge over an in-flight main CI or claim native-client acceptance until its result is checked.

## Desktop shell

Reuse the locked React dashboard build at dashboard/dist. Add a Rust Tauri 2 application under dashboard/src-tauri; candidate direct versions tauri =2.13.0 and tauri-build =2.8.0 from docs.rs (https://docs.rs/tauri/2.13.0/tauri/ and https://docs.rs/tauri-build/2.8.0/tauri_build/). No Cargo.lock yet; direct pins are not a complete reproducible dependency graph.

Single programmatically created local WebView window, restrictive CSP, no global Tauri API, no capability files, no application commands, plugins, sidecar, asset protocol, external URL or credential injection. Navigation policy restricts the expected platform-specific bundled origin and root/index path, rejects new windows. Browser file input remains the only data entry point; no native filesystem bridge. The current application displays untrusted historical aggregate data only. Tauri empty capability list ordinarily includes files from capabilities/ if present, so static tests explicitly check the absence of that directory. Config and source assertions are not a runtime security proof. No Go sidecar, Controller API calls, token handoff or background services.

## CI probe

Existing workflow gains a Linux-only desktop compile candidate job: static policy tests, locked npm build, deterministic temporary RGBA icon, hosted WebKit/GTK development packages, candidate Cargo.lock generation and cargo check --locked. Only the candidate lock is uploaded, not an executable or installer. Rust compiler version logged, not yet pinned. See https://v2.tauri.app/start/prerequisites/ and https://v2.tauri.app/security/capabilities/. No installation on user hardware.

## Acceptance still required

Inspect compile logs and review/commit candidate Cargo.lock, check dependency advisories, pin supported Rust toolchain, verify asset/CSP/navigation policy with actual WebViews, test file import and close behavior. macOS/Windows compile/runtime, Windows ICO and platform bundle assets are outstanding. No native bridge implemented; do not enable arbitrary commands or pass session credentials into frontend. Cross-process management authentication and production Controller remain separate gates. P00 NO-GO.
