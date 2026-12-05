# M06-04D — Desktop lifecycle and nonpersistent imported state

CI #165 (833f7ff064dba3359aa1b8f4a0f4ed2586652446; https://github.com/jason22432150/ci-fleet-spec/actions/runs/47321648078) passed all five jobs. Dashboard 145002368738: 29 tests, 29 pass, zero fail/skip, npm audit reports zero vulnerabilities. Desktop 145002368787: five static policy tests, ten native PASS markers including scoped native handshake, previous IPC denial and CSP/navigation/popup/import regression. Go macOS 145002368664, Windows 145002368680, Ubuntu 145002368841 succeeded. M06-04C3 Linux accepted. This does not establish trusted controller IPC or Rust advisory status.

## Lifecycle behavior and verification

Retain Tauri default last-window exit behavior, no close interception, tray, hide-to-background, service control, additional native commands or process launcher in production app. Desktop is a disposable offline viewer; a future controller service must remain independent. Do not start a background service to demonstrate this test.

Extend native WebDriver smoke: after Clear regression, reimport synthetic snapshot and delete session while loaded; create a new session in same isolated HOME/XDG directories and check unknown metrics, no imported status and fresh constant bridge handshake. Distinguish this from proof of OS process exit.

Separate actual direct binary launch test in hosted Linux, without TAURI_WEBVIEW_AUTOMATION or WebDriver, using new private Xvfb and D-Bus, temporary profile and unprivileged Openbox window manager. Require empty initial virtual desktop, one main window with exact title and PID matching spawned application, send EWMH _NET_CLOSE_WINDOW via wmctrl -ic, require actual child wait exit status 0 within 15 seconds and no remaining managed window, then repeat launch/close on same profile. Signal cleanup on failure is never counted as normal close. Test owns only its spawned process groups; no global process killing. Openbox and wmctrl are runner system packages, not added app dependencies.

CI pending. These tests do not prove all WebKit children exit, secure deletion from disk, crash recovery, concurrent instance exclusion, macOS quit/menu behavior, Windows close or production service independence. No controller connected, no new permissions or lock changes. Next M06-04E cross-platform native compile; Rust advisory review before release. Draft PR #1 unmerged, P00 NO-GO.
