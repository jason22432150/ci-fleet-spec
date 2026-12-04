# M06-04F1 — Desktop dependency advisory gate

## Native build acceptance

CI #167 at f6270ae4eea2810df813357c5b6301e7a5d82073 passed all eight jobs: https://github.com/jason22432150/ci-fleet-spec/actions/runs/47324120225.

- Linux desktop 145010779000: linked binary, exact lock pre/post, 5 static policy tests, 11 WebView PASS markers, 2 direct WM close/exit-zero cycles.
- macOS ARM64 145010779089: native host aarch64-apple-darwin, Xcode 16.4 (16F6), linked Mach-O architecture PASS, exact lock pre/post, 5 static tests.
- macOS Intel 145010779120: native host x86_64-apple-darwin, Xcode 16.4 (16F6), linked Mach-O architecture PASS, exact lock pre/post, 5 static tests.
- Windows AMD64 145010779182: native host x86_64-pc-windows-msvc, linked PE32+ architecture PASS, exact lock pre/post, 5 static tests.
- Dashboard 145010778690 and Go Windows 145010779135, Ubuntu 145010779168, macOS 145010779213 all passed.

M06-04E1 linked desktop build accepted across four targets. No macOS/Windows GUI or installation acceptance is implied.

## Rust dependency advisory gate

Use cargo-audit 0.23.0 (released 2026-11-10 per https://docs.rs/crate/cargo-audit/0.23.0) and Rust 1.100.1. New independent Ubuntu read-only CI job installs the official crates.io scanner using its own published lock (--locked) and isolated temporary Cargo home/root. Audit the existing verified Cargo.lock from outside the project via explicit --file, so the scanner does not generate a project lock or read its Cargo configuration. Use current RustSec advisory database (https://rustsec.org/), no target filters, ignored IDs, auto-fix or severity threshold. All warnings are strict acceptance blockers for initial review; warnings such as unmaintained crates must be distinguished from actual vulnerabilities and reviewed individually before any exception. Scanner or advisory database failures fail the job. A final always-run step checks exact application lock and tracked manifests again. Do not install the scanner on the user host.

This adds no app dependency, changes no app lock, native permission, controller or packaging behavior. The scanner has its own third-party dependency graph; pinning version and published lock is not a supply-chain attestation. Current advisory data changes over time, so scan result is time-specific, not reproducible historical database evidence or proof of absence of flaws. Native WebKitGTK, WKWebView, WebView2, OS libraries, package signatures and runtime exploitability are not covered by a Cargo.lock scan.

New PR CI pending. Review actual advisories and distinguish scanner failures from findings before desktop acceptance; no automatic exceptions or release. macOS/Windows GUI smoke, install/signing and production authenticated IPC remain open. Draft PR #1 unmerged. P00 NO-GO.
