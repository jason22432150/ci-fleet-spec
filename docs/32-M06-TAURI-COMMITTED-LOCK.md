# M06-04A3 — Committed Rust lock and Linux linked-build evidence

CI #158 (PR #1 head 77fe3c35584281d0a4b7950463214a2c5c99d749, https://github.com/jason22432150/ci-fleet-spec/actions/runs/47295399155) passed all five jobs: desktop 144913723281, macOS 144913723562, Windows 144913723688, dashboard 144913723705 and Ubuntu 144913723996. Desktop logs confirm exact verified CI #155 lock before and after build, Rust/Cargo 1.100.1, successful cargo build --locked and executable existence test. This is a linked Linux debug binary, not a runtime or package acceptance.

## Exact lock committed

Read 67 consecutively numbered Base64 chunks (0–66, 135344 encoded characters) from the successful desktop job. Created a Git blob directly from these bytes; the server returned cec80cc02e7a13ccc80d45eb632c02142c73981b, matching the previously inspected artifact's Git blob SHA. Cargo.lock is committed atomically with removal of artifact retrieval, temporary chunk output and Actions read permission. No re-resolution, hand reconstruction or dependency change. CI now requires tracked Cargo.lock, checks exact SHA-256 bb80969d9618c7a3e1d4c78db852d7c66a2cef3b666afc0f98d1dec7b6caf8ac and registry inventory before and after the pinned build. Missing or changed lock fails closed. Future dependency updates must deliberately review and update both lock and verifier.

## Remaining gates

New PR CI must validate committed-only build. No advisory review of the Rust graph or native system libraries, no GUI launch, no actual WebView rendering/file-input/security test, no independent reproducibility proof, no macOS or Windows Tauri build. Next M06-04B: isolated hosted Linux WebView runtime smoke with synthetic data and no native privileges/commands; Rust advisory review before packaging. Draft PR remains open, main unchanged, no release or user-host changes. P00 NO-GO.
