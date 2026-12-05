# 里程碑與開發待辦

以下為本地規劃 ID，尚未建立 GitHub Issues。MVP 以 macOS 本地、Linux/Windows hosted 為第一條 end-to-end 路徑，再完成三平台 Agent；不把規劃視為完成。

| ID | 里程碑 | 待辦 | 驗收 |
|---|---|---|---|
| P00 | 技術驗證 | Scale Set/JIT、variables、權限、三平台 Runner、隔離限制 | 有實際測試紀錄與 go/no-go；無結果不得宣稱已驗證 |
| M01 | 基礎 | Go/Tauri/React monorepo、lint、test、hosted CI、版本及授權 | 三平台 build/test 工作通過，無敏感資料 |
| M02 | Controller/Agent | SQLite、API、配對、mTLS、heartbeat、host budget | 兩 Agent 配對、斷線/撤銷拒絕、Controller 重啟恢復 |
| M03 | GitHub | App onboarding、repo scope、listener、JIT、Native | 私人測試 repo 一個 job 一個 Runner、成功/失敗均清理 |
| M04 | Hybrid | 路由規則、YAML 掃描、PR/rollback、matrix 相容性 | Mac 本地 + Linux/Windows hosted，同一 workflow 結果/Artifacts 可查 |
| M05 | 多主機 | Pool/profile、資源 reservation、0..N、drain、reconcile | 三平台實際執行；同 pool 多節點不超額，busy runner 不被回收 |
| M06 | GUI/服務 | 基本 Dashboard、CLI、系統服務、安裝/移除、診斷 | 各 OS 安裝與背景運作驗收；GUI 關閉不中斷 |
| M07 | Alpha | 安全、端到端、文件、發布 | 通過下列 Alpha gate，產出 release artifact |
| M08 | 隔離 | Docker、Tart | 每 job 新環境、故障/重啟清理、網路與憑證隔離驗收 |
| M09 | VM | Hyper-V、PVE、WSL2、KVM/Podman | 實際 VM clone/start/cleanup；共用 host 容量受控 |
| M10 | 動態 Hybrid | 前置路由、成本限制、失敗回退 | 雲端狀態來源與 stale/failure 行為驗證，無重複部署 |
| M11 | 效能與電源 | Cache、Warm Pool、WOL、CI-AutoPilot event | Cache 信任範圍隔離，實測節省時間，關機不影響 busy job |
| M12 | Stable | 自動更新、完整跨平台回歸、恢復文件 | 更新驗證、rollback、實機三平台驗收 |

## Alpha gate
1. 真實 GitHub 私人測試 repo：同一 commit 的 macOS 本地、Linux/Windows hosted job 各自成功，runner 名稱與 OS/arch 證據可查，產物可下載。
2. 改路由後的新 workflow 依設定執行；原 workflow 透過 rollback 恢復；matrix、不支援的 runs-on 不被誤改。
3. Linux x64、Windows x64 及 macOS ARM64 Native 各完成一個真實測試。至少兩個 Agent 加入同 Controller；同池多主機調度若缺硬體可先用模擬測試，但 Alpha 正式驗收仍需實機。
4. 0→N→0，取消/失敗/啟動錯誤/斷線/重啟後清理，忙碌 Runner 不提前銷毀；資源 reservation 不超額；不可驗證 ownership 的環境不刪除。
5. GUI 關閉、Controller 短暫中斷及恢復，已開始的 job 能否繼續須實測；不能保證的情況明示。
6. Security S01–S09、私密資料掃描、安裝/移除、操作手冊；公開 repo 預設禁止本地。
7. GitHub-hosted CI 全部通過、實機驗收證據附於 release checklist。未完成不得標記 Alpha 已驗收。

## 初期工作順序
先 P00 的無憑證單元測試與文件驗證，建立最小 private repo smoke test，再建 monorepo。若需要 GitHub App 私鑰、私人測試 repo 授權或硬體操作，請使用者在本地設定，不要求在對話貼入秘密。


## CI #136 and parallel offline routing foundation (M04-01)
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47159634911 at ba14344f5b2b268139617797d6cba2f23670f395: Windows 144443194527, macOS 144443194929, Ubuntu 144443195313 all success; raw logs confirm credential and integrated bootstrap review, no Go FAIL/SKIP, modules verified. OAuth fallback fix accepted in hosted CI only. P00 remains NO-GO; operator has not approved live Native trust/secret-at-rest or isolated alternative. To avoid further redundant synthetic P00 work, advance independent pure routing policy M04-01 in parallel (not milestone acceptance); see docs/12-M04-OFFLINE-ROUTING.md. No live calls, workflow editing, actual routing, host changes or credentials. CI pending.


## CI #137 and M05-01 offline capacity foundation
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47237955169 at 783242ee6ee7a630622131b1f8cd89aa46fe50eb: Ubuntu 144721786788, Windows 144721786967, macOS 144721786990 success; raw logs confirm 26 routing subcases plus parent on each platform, all modules verified, no Go FAIL/SKIP. Added internal/capacity profile and deterministic single-pool shared physical host budget estimate with strict compatibility, verified freshness, trust/readiness/power gates, CPU/RAM/disk/slot limits, priority and stable tie-break. Tests pending; no actual reservations or providers, no host changes, no new workflow/dependencies. See docs/13-M05-OFFLINE-CAPACITY.md. P00 remains NO-GO; not milestone acceptance.


## CI #138 and M05-02 atomic in-memory ledger
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47246720364 at 92a0146c2c78b41bc94db16c227f413fa88c4172: Ubuntu 144751741108, macOS 144751741488, Windows 144751741668 success; raw logs confirm 44 capacity cases (46 PASS lines including test grouping), modules verified, no Go FAIL/SKIP. Added internal/capacity Ledger with single mutex spanning compatibility check and Host/Agent/Pool budget deduction, exact ID replay/conflict, fresh fixed inventory generation, no automatic capacity reclamation. Tests pending. See docs/14-M05-RESERVATION-LEDGER.md. No deployment or actual Runner; in-memory only, restart recovery/durable reservation/Agent recheck and terminal release remain open. P00 NO-GO; no milestone acceptance.


## CI #139 and M05-03 reservation lifecycle
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47247833806 at b141b876262b4c550fa4a21e281e2fbb49f22587: macOS 144755546173, Windows 144755546476, Ubuntu 144755546510 success; raw logs confirm all 30 TestLedger PASS lines on each platform, modules verified, no Go FAIL/SKIP. Added exact revision-CAS lifecycle under existing Ledger mutex; explicit full-batch terminal evidence credit, quarantine hold, released tombstones and replay current state. See docs/15-M05-RESERVATION-LIFECYCLE.md. Evidence provenance remains future work; accounting only, no actual Runner/process/release/cleanup, no durable storage. CI pending, P00 NO-GO, not milestone acceptance.


## CI #140 and M05-04A checkpoint foundation
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47248721775 at f55c389c57ab9fc9880b38b874dfa0ba8bda9b19: macOS 144758579592, Ubuntu 144758579982, Windows 144758580047 success; raw logs confirm 22 TestLifecycle PASS lines on each, no Go FAIL/SKIP, modules verified. Added offline validated checkpoint and database/sql SQLite CAS contract; actual driver, atomic integration and restart recovery not implemented. See docs/16-M05-CHECKPOINT.md. CI pending. P00 NO-GO.


## CI #141 and M05-04B driver verification
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47253060085 at 4920d1a5c9e5659332f145b3b7d43076b396493d: Ubuntu 144773408547, Windows 144773408783, macOS 144773409073 success; raw logs 21 checkpoint PASS lines each, modules verified, no Go FAIL/SKIP. Local proxy DNS failed. Pinned test-only CGO SQLite driver v1.14.53, disposable alternate module with official sumdb, actual SQLite WAL/FULL CAS/reopen/concurrent/invalid-row tests in existing hosted CI; pending. See docs/17-M05-SQLITE-DRIVER.md. Production dependency/sums and atomic accounting persistence remain open. P00 NO-GO.


## CI #142 and M05-04C checkpoint successor integrity
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47254340429 at 392dcc3148a726f44b33eff83c9b9d76564509dc: Windows 144777720518, macOS 144777720966, Ubuntu 144777721002 success. Raw logs confirm SQLite 3.54.1, WAL/FULL, 5000 ms timeout, six integration PASS lines per platform and matching module checksums. M05-04C validates independently valid predecessor/successor snapshots, immutable baseline and reservation identity, monotonic time, one accounting mutation per write, retained tombstones, and exact predecessor payload in SQL CAS. No-op/accounting-identical clock advances permitted. Initial insert is still an inspection snapshot, not restart authorization. Added unit and actual-driver regression cases; CI pending. This does not authenticate terminal evidence or persist Ledger mutations atomically; production DB opener, ownership, recovery and publication remain open. P00 NO-GO; no live job or credentials.


## CI #143 and M05-04D durable reservation ledger
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47255397116 at ae0cc6d017d6883bba4e6a76bd87a141c5291375: macOS 144781259420, Ubuntu 144781259811, Windows 144781259815 success. Raw logs confirm 18 successor and six SQLite integration PASS lines per platform, no Go FAIL/SKIP, modules verified. M05-04D adds an offline DurableLedger with candidate-copy accounting, exact acknowledged payload CAS, persist-before-publish, permanent halt on uncertain persistence, verified read-only replay, and new-generation-only initialization. Fault injection and actual SQLite tests added; CI pending. See docs/18-M05-DURABLE-LEDGER.md. No production Controller wiring, secure DB opener, recovery admission, authenticated terminal evidence or live Runner. P00 remains NO-GO. Next M05-04E recovery classification.


## CI #144 and M05-04E recovery inspection
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47263097714 at e7487451bc9a17c88a3212090634b4402da44a4b: Windows 144807144240, Ubuntu 144807144451, macOS 144807144589 success. Raw logs confirm 13 durable and eight SQLite PASS lines each, modules verified and no Go FAIL/SKIP. M05-04E adds read-only recovery classification, explicit generation/clock/durable revision validation, optional acknowledged anchor comparison, canonical payload digest, historical hold/quarantine/tombstone dispositions, and unconditional admission denial. Actual SQLite read-only/missing-schema regression and unit tests pending hosted CI. See docs/19-M05-RECOVERY-INSPECTION.md. No executable restore, trusted anchor persistence, external reconciliation, or actual Runner; P00 NO-GO. Next M05-05 independent reconciliation policy.


## CI #145 and M05-05A reconciliation review policy
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47271659234 at d474d2c333dbbd450af85bd4c939c9089e8b0fc9: macOS 144835458613, Ubuntu 144835458909, Windows 144835459109 success. Raw logs confirm 30 recovery and nine SQLite PASS lines per platform, modules verified, no Go FAIL/SKIP. Added offline generation/revision/digest-bound reconciliation, per-reservation identity and full-batch scope assertions, independent freshness checks, busy/present/pending/conflict holds, exact-anchor and start-fence review gate, unconditional admission/release/cleanup denial. Unit tests pending hosted CI. See docs/20-M05-RECONCILIATION-POLICY.md. No authenticated collectors, actual fencing, cross-reservation identity validation, live Runner or multi-host acceptance. Next M05-05B observation collection/identity contract. P00 NO-GO.


## CI #146 and M05-05B observation inventory contract
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47272398623 at 418421475c28ee18469bff0929e586d90840ed68: Ubuntu 144837917986, macOS 144837918269, Windows 144837918388 success. Raw logs confirm 44 reconciliation and nine SQLite PASS lines per platform, modules verified, no Go FAIL/SKIP. Added offline checkpoint-bound observation rounds, all baseline host/repository scope coverage, bounded page sequences and totals, exact runner identity bindings, duplicate/orphan rejection, cross-source identity correlation and derived count review. New unit tests pending hosted CI. See docs/21-M05-OBSERVATION-INVENTORY.md. No authenticated collectors, actual API paging/fencing, pending operation identity inventory, live execution or automated release. Next M05-05C evidence-to-lifecycle review binding. P00 NO-GO.


## CI #147 and M05-05C lifecycle review binding
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47273912921 at fd5cc9575d1f2c2656563da36a8efa038ba7dd37: Windows 144842916608, Ubuntu 144842916985, macOS 144842916997 success. Raw logs confirm 50 observation inventory and nine SQLite PASS lines per platform, modules verified, no Go FAIL/SKIP. Added offline one-shot review tickets bound to acknowledged durable revision, checkpoint digest, round digest, reservation lifecycle and freshness. Completion under ledger mutex repeats store and full-round validation and checks independent reviewer assertions; no accounting writes or permission to release. Unit and actual SQLite tests pending hosted CI. See docs/22-M05-LIFECYCLE-REVIEW.md. In-memory replay protection only; authenticated collectors/reviewers, durable audit, pending-operation identity, actual fencing and live multi-host acceptance remain open. Next review M05 offline acceptance and M06 prerequisites; P00 NO-GO.


## CI #148, M05 offline acceptance and M06-01 management status
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47276202869 at 8d9ffc169064bc8140bda38d16b139974ba0ef04: Ubuntu 144850437817, macOS 144850438148, Windows 144850438155 success. Raw logs confirm 309 capacity-family PASS lines per platform (including 26 lifecycle review and 10 SQLite), modules verified, no Go FAIL/SKIP. All 11 listed offline M05 steps have successful hosted CI; formal M05/Alpha live acceptance remains blocked. See docs/23-M05-OFFLINE-ACCEPTANCE.md. M06-01 adds shared historical aggregate status and bounded stdin-only cifleet-inspect CLI with generic safe errors and unconditional live/admission/release/cleanup denial. Tests pending hosted CI. See docs/24-M06-OFFLINE-STATUS.md. No live service, GUI, production DB opener or host changes. Next M06-02 offline Dashboard presentation. P00 NO-GO.


## CI #149 and M06-02 offline Dashboard foundation
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47277218041 at bede74d70b2aa7a06e8774ad7d7c67796a6fcb99: macOS 144853789725, Ubuntu 144853790046, Windows 144853790103 success. Raw logs confirm 15 status, nine CLI, ten SQLite PASS lines per platform, modules verified, no Go FAIL/SKIP. Added React/TypeScript static offline dashboard, bounded local aggregate import, strict status validation, historical lifecycle counts, unknown live state, and no action authority. Local registry DNS failed; exact candidate dependencies and hosted Ubuntu bootstrap lock/typecheck/test/build job pending CI. Review and commit lock before reproducible acceptance; browser smoke and security audit remain open. See docs/25-M06-OFFLINE-DASHBOARD.md. No production UI/service, credentials, host changes or real runner. P00 NO-GO.


## CI #150 and M06-02B locked Dashboard build
CI #150 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47279119905 at 3c2c6155c1ff96383758034496e1f22a27724e95: all four jobs succeeded; dashboard 144860090870 confirmed Node 24.22.3/npm 11.19.1, eight packages, 27/27 tests, typecheck and static build. Downloaded artifact 15813814091 and verified ZIP digest and committed lock blob identity. Added exact dependency and toolchain gate, no lock bootstrap, locked npm ci, repeated build hashes, immutable lock check and high-severity audit gate. See docs/26-M06-DASHBOARD-LOCK.md. New CI pending. Browser and independent reproducibility/security review remain open; next M06-03 offline management API after locked CI. No release, no host changes, P00 NO-GO.


## CI #151 and M06-03A offline management API
CI #151 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47285010088 at 9fb408a1da7dc9127ef31d9ad72e97613ed8ac04: dashboard 144879460962, macOS 144879461358, Ubuntu 144879461396, Windows 144879461526 success. Dashboard logs confirm exact locked dependencies, 27/27 tests, three repeated build hashes OK, npm audit zero reported vulnerabilities. M06-02 offline build accepted. Added immutable checkpoint-validated historical status and health HTTP handler, literal loopback authority and peer checks, token digest verification, strict GET-only routes and safe errors. New tests pending hosted CI. See docs/27-M06-OFFLINE-MANAGEMENT-API.md. No socket listener, production credentials, browser CORS, actual readiness or runner operations. Next M06-03B bounded disposable loopback transport and shutdown contract. P00 NO-GO.


## CI #152 and M06-03B disposable loopback transport
CI #152 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47288262099 at d36ea3d027bb97e8191a2732e2ae38126856fd19: Ubuntu 144890137751, Windows 144890137912, macOS 144890138028, dashboard 144890138066 success. Raw Go logs confirm 31 API and ten SQLite PASS lines per platform, modules verified, no Go FAIL/SKIP. Added explicit ephemeral IPv4 loopback server, random session token, bounded accepted connections, header/time limits, disabled keep-alives, context cancellation and bounded graceful shutdown with force-close fallback. Actual localhost HTTP/TCP regression tests pending hosted CI. See docs/28-M06-LOOPBACK-TRANSPORT.md. No installed daemon, production authentication, network exposure or Runner operations. Next M06-03C explicit native management client. P00 NO-GO.


## CI #153 and M06-03C native management client
CI #153 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47289375056 at bc82bab41bae7d32b2cfd27f89cc2dc505721d62: dashboard 144893789246, Ubuntu 144893789502, macOS 144893789542, Windows 144893789749 success. Raw Go logs confirm seven transport, 31 API and ten SQLite PASS lines per platform, modules verified, no Go FAIL/SKIP. Added in-process session-bound native client with fixed GET endpoints, direct loopback, no proxy/redirect/cookie/compression, bounded time/response, strict canonical JSON and historical-only semantic validation. Real local session and hostile response tests pending hosted CI. See docs/29-M06-NATIVE-CLIENT.md. No authenticated cross-process IPC, Tauri bridge, live controller or job operations; next M06-04A offline desktop integration after CI. P00 NO-GO.


## M06-04A independent Tauri desktop shell candidate
Based on b9faac72d374b5dd9bf77d610e203c5cffdc7584 (CI #154 still running when branch started). Added Tauri 2 offline desktop shell reusing the locked React dashboard, single local window, no native command bridge or capabilities/plugins, restrictive CSP and navigation policy, static policy tests, hosted Linux cargo-check candidate with lock artifact. See docs/30-M06-TAURI-OFFLINE-SHELL.md. Rust lock, actual WebView and three-platform build acceptance remain open. Do not supersede in-flight main CI. P00 NO-GO.


## CI #154/#155 and M06-04A2 exact Rust lock review
CI #154 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47290505546 at b9faac72d374b5dd9bf77d610e203c5cffdc7584: all four jobs success, 40 native client PASS lines per Go platform, no Go FAIL/SKIP. CI #155 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47291191143 at a716464273e0522cb27bbb3f2ecb1d4404818fca: all five PR jobs success, Linux desktop job 144899732449 passed three policy tests and cargo check. Exact CI lock artifact 15820260895 downloaded and verified (399 registry packages; lock SHA-256 bb80969d9618c7a3e1d4c78db852d7c66a2cef3b666afc0f98d1dec7b6caf8ac). Pin Rust 1.100.1 and replace generation with temporary read-only artifact retrieval, hash-verified lock metadata transfer and cargo build --locked (no launch). See docs/31-M06-TAURI-LOCK-REVIEW.md. New PR CI pending; exact lock not yet committed. Main unchanged, PR draft, no hardware changes, P00 NO-GO.


## CI #158 and M06-04A3 committed Rust lock
CI #158 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47295399155 at 77fe3c35584281d0a4b7950463214a2c5c99d749: all five PR jobs succeeded; desktop 144913723281 confirmed exact lock pre/post, Rust/Cargo 1.100.1, linked debug binary build and executable check. Reassembled 67 numbered lock chunks, Git blob cec80cc02e7a13ccc80d45eb632c02142c73981b matched CI #155 artifact identity. Atomically committed Cargo.lock and removed temporary artifact import, Base64 output and actions:read permission. CI now requires committed exact lock; no dependency re-resolution. See docs/32-M06-TAURI-COMMITTED-LOCK.md. New PR CI pending; Rust advisory review, Linux WebView smoke and other native platforms remain open. Main unchanged; P00 NO-GO.


## CI #159 and M06-04B native Linux runtime smoke
CI #159 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47298082301 at d3b6c1cfc824eebf3e46e6f4a10dbe1ad0b10386: all five jobs passed; desktop 144922494868 confirmed committed exact lock pre/post, pinned Rust/Cargo 1.100.1, three policy tests and linked Linux binary. Added native WebKitWebDriver + Xvfb hosted smoke, synthetic file-input import/rejection/clear, local DOM/CSS/offline status assertions, bounded cleanup; no application commands or dependency lock changes. See docs/33-M06-LINUX-WEBVIEW-SMOKE.md. Runtime CI pending, Rust advisory review and other native platforms remain open. Draft PR remains unmerged, P00 NO-GO.


## CI #160 and M06-04B1 Ubuntu WebDriver compatibility
CI #160 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47299477160 at b47ceb96fecadb3a7c447faaed19149ac82e4f6a: all four non-desktop jobs succeeded; desktop 144927121082 linked Linux binary and verified locked dependencies but failed apt step 9 (exit 100, webkit2gtk-driver replaced by webkitgtk-webdriver). Runtime never ran. Select actual apt candidate (new then legacy), verify installed driver/tools, add bounded synthetic driver diagnostic tail. See docs/34-M06-WEBVIEW-DRIVER-COMPAT.md. New PR CI pending; no app permission or lock changes. P00 NO-GO.


## CI #161 and M06-04B2 early native prerequisite gate
CI #161 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47306650341 at bbb9f6d4f944701dd35bec27f5e03f4f8e38b015: four non-desktop jobs succeeded; desktop 144951264476 linked Linux binary and verified lock but exited 100 in step 9 immediately after Ubuntu 26.04.1 OS identification, before package selection output. Exact apt-cache failure cause not established. Replace candidate parsing with explicit Ubuntu 26.04/24.04 package mapping, log selection, simulate and install matched native dependencies together before Rust build, verify driver executable. See docs/35-M06-WEBVIEW-EARLY-PREREQUISITES.md. New PR CI pending; no runtime acceptance, no app permissions/lock changes. P00 NO-GO.


## CI #162 and M06-04C1 native permission denial
CI #162 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47309526194 at 5c255d73be28786ab4e03c259599c544cdeecd47: all five jobs succeeded. Desktop 144961001485 confirmed Ubuntu 26.04.1, WebKitWebDriver 2.52.6-0ubuntu0.26.04.2, exact lock and linked binary, five native smoke PASS markers (React/CSS, real file input, invalid authority denial, reimport/clear, session shutdown). Basic Linux M06-04B accepted. Added exact static no-command/capability/CSP checks and real internal IPC probes requiring explicit native permission denial for app metadata and title mutation. New PR CI pending. See docs/36-M06-NATIVE-PERMISSION-GATE.md. No positive native command grants, controller connection or host changes. P00 NO-GO.


## CI #163 and M06-04C2 native WebView resource/navigation denial
CI #163 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47318156519 at ffdcb456a9383d8b02b9fa112f9f28b74285751e: all five jobs passed; desktop 144990420637 five policy tests and six runtime PASS markers, including explicit native IPC denial. M06-04C1 Linux acceptance complete. Added isolated loopback HTTP canary with positive control, enforced CSP event assertions (fetch/image/frame), no actual request, original document/URL checks after disallowed navigation, and target=_blank window-handle check. See docs/37-M06-WEBVIEW-ISOLATION.md. New PR CI pending; no new native permissions, lock or application changes, no real external sites or credentials. P00 NO-GO.


## CI #164 and M06-04C3 scoped native handshake
CI #164 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47319722308 at cfdf9ba59736e73aca8475fed8e9de9667f3f1c8 passed all five jobs; desktop 144995781223 five static and nine runtime PASS markers including enforced CSP, navigation and popup denial. M06-04C2 accepted on Linux. Added only offline_bridge_info constant read-only command with AppManifest and one local main-webview grant, no core default, frontend timeout/strict constant check and independent offline label, positive runtime/negative regression tests. See docs/38-M06-OFFLINE-NATIVE-BRIDGE.md. CI pending, no Go IPC/live authority/credentials, lock changes or host changes. P00 NO-GO.


## CI #165 and M06-04D desktop lifecycle
CI #165 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47321648078 at 833f7ff064dba3359aa1b8f4a0f4ed2586652446 passed all five jobs; dashboard 145002368738 29/29 tests, npm audit zero, desktop 145002368787 five policy tests and ten runtime PASS markers including scoped native bridge. M06-04C3 Linux accepted. Added same-profile WebDriver restart with loaded historical state and independent direct native launch/normal WM close/exit-zero two-cycle test using private Xvfb/Openbox. Retain default Tauri last-window exit, no background service coupling or extra commands. See docs/39-M06-DESKTOP-LIFECYCLE.md. CI pending; other platforms, full process cleanup/crash recovery, Rust advisory review remain open. P00 NO-GO.


## CI #166 and M06-04E1 native macOS/Windows build matrix
CI #166 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47322843838 at 2f925c3193b52febe2ecee0d90c2e50f40af2672 passed all five jobs; desktop 145006441839 five policy checks, eleven WebView PASS markers and two direct normal close exit-zero cycles. M06-04D Linux accepted. Add native hosted macos-15 ARM64, macos-15-intel X64 and windows-latest X64 locked desktop builds, verify host/target and Mach-O/PE architecture, deterministic ICO and lock LF checkout. See docs/40-M06-NATIVE-DESKTOP-BUILDS.md. New PR CI pending; no native GUI acceptance on macOS/Windows, signing, release or user host changes. P00 NO-GO.


## CI #167 and M06-04F1 desktop Rust advisory gate
CI #167 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47324120225 at f6270ae4eea2810df813357c5b6301e7a5d82073 passed all eight jobs. Linux desktop 145010779000 passed full regression; native linked Mach-O ARM64 145010779089, Intel 145010779120 (both Xcode 16.4) and Windows PE32+ AMD64 145010779182 verified exact lock, actual host/target and executable header. M06-04E1 accepted as linked builds, not GUI/installer acceptance. Added independent read-only RustSec cargo-audit 0.23.0 locked installation and entire verified lock scan outside project, strict warnings and no ignores, unchanged lock verification. See docs/41-M06-DESKTOP-RUST-ADVISORY.md. CI pending; review results before acceptance, macOS/Windows runtime and native system-library advisories remain open. P00 NO-GO.


## CI #168 and M06-04F2 chrono exposure investigation
CI #168 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47325375718 at 9f52e8651e0adfe508fa2aadbe11d8ca43bf3bfe: eight build/test jobs passed, RustSec 145015061177 loaded 1597 advisories and scanned 400 packages; one denied unmaintained warning chrono 0.4.45 RUSTSEC-2026-0543 (no fixed upgrade), no reported vulnerability; exact lock unchanged. Lock sole incoming edge serde_with 3.25.0. Four native build logs downloaded chrono but show no compilation of it; not proof of inactive dependency. Add native target-selected graph/inverse/parent feature evidence, retain strict audit without exception. See docs/42-M06-CHRONO-EXPOSURE.md. New CI pending; known maintenance warning expected to block until reviewed, no app/lock changes. P00 NO-GO.


## CI #169 and M06-04F2B exposure regression
CI #169 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47326891648 at 85b3c73455c2573b16245c6fb85cdcd85ea4c8e2: seven jobs succeeded; Windows 145020234082 linked native PE and reported chrono_entries=0 but failed printing Unicode tree (CP1252); RustSec 145020234377 retained one denied chrono maintenance warning. Linux 145020233878, macOS ARM64 145020234061 and Intel 145020233628 reported chrono_entries=0 and passed. Use ASCII Cargo tree and strict UTF-8 stdout; turn inactive chrono and absent integration feature into a mandatory regression gate. See docs/43-M06-CHRONO-REGRESSION.md. CI pending; no exception or app/lock changes, strict audit remains. P00 NO-GO.


## CI #170 and M06-04F2C structured review
CI #170 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47328109890 at 0960448512aa2249d5a67f7acc9cb7508d5a2d72: eight jobs passed; all four native selected graphs and feature gates confirmed chrono absent, Windows encoding fixed; RustSec 145024424092 still denied single maintenance warning. Added strict JSON review classification and synthetic tests, exact lock/advisory/category/version and proposed UTC expiry 2027-01-03; scanner exit retained, no exception approved. See docs/44-M06-CHRONO-STRUCTURED-REVIEW.md. New CI pending. Explicit operator approval required before any exception; P00 NO-GO.


## CI #171 and M06-04F3A real CLI-to-WebView contract
CI #171 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47329878825 at b420defcef848490400d72aa0e2cdaaf8bec2979: eight jobs succeeded; advisory 145030509251 seven review tests passed, actual JSON matched candidate NOT APPROVED, DB 5cbfe494a310f0527586e8caed26224659dc12c5, strict exit 1, unchanged lock. M06-04F2C diagnostic accepted, no exception. Add hosted canonical synthetic checkpoint generator and actual Go CLI binary output import into real Linux WebView, verify aggregate reservation counts, stale historical label, denied authority, no identity leak. See docs/45-M06-CLI-DESKTOP-INTEGRATION.md. New CI pending; strict audit and merge/release blocker retained. P00 NO-GO.


## CI #172 and M06-04F3B CLI failure contract
CI #172 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47331099107 at 0e190f89d26e96453d7afb170ab98db52b10860c: eight jobs passed; Linux desktop 145034626550 actual Go CLI output imported, existing native regressions passed; advisory 145034626100 candidate NOT APPROVED, strict exit 1, unchanged lock. M06-04F3A accepted. Add ten actual CLI rejection cases and import actual empty rejected output to require clearing prior UI history and valid recovery. See docs/46-M06-CLI-REJECTION-INTEGRATION.md. New CI pending; no app/lock/security waiver or host changes. P00 NO-GO.


## CI #173 and M06-05A independent offline service foundation
CI #173 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47332653106 at 2ec5577851402710896a7253814b1ebfcc5b36d0: eight jobs passed, Linux 145039957767 ten actual CLI rejection cases, thirteen native WebView markers and two normal close cycles; M06-04F3B accepted. RustSec 145039957116 strict exit 1, candidate NOT APPROVED, no waiver; M06-04 merge/release blocked. Parallel offline service lifecycle foundation internal/service and hosted-only foreground probe, context cancellation, exact denied-authority records, actual macOS/Linux signal smoke. See docs/47-M06-SERVICE-FOREGROUND.md. No service installation, controller readiness or user host changes. New CI pending. P00 NO-GO.


## CI #174 and M06-05B disabled launchd previews
CI #174 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47334441705 at 47dfcd27c97e87db145b85b90250ea0d76b0d868: eight jobs passed; macOS 145046096782 and Linux 145046096896 three foreground unit and three actual subprocess PASS markers each, Windows 145046096903 three unit tests; M06-05A accepted. RustSec 145046096302 strict exit 1, no waiver. Added fixed non-installable disabled controller/agent launchd preview serializer and exact policy tests, native macOS plutil lint only. See docs/48-M06-LAUNCHD-PREVIEW.md. CI pending; names/paths proposed, no account creation, actual service registration or launch. P00 NO-GO.


## CI #175 and M06-05C1 identity separation contract
CI #175 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47335791131 at 95108c30d5c539b3f98eaabbb6fde5982abfdb09: eight jobs passed; macOS 145050681719 and Linux 145050681614 four preview tests each, native plutil both previews OK. M06-05B accepted as design/format only. RustSec 145050681096 strict exit 1 no waiver. Added pure Go synthetic three-role identity separation review and negative tests. Conservative no-shared-group rule may reject ordinary macOS implicit memberships; refine before any actual host decision, never alter system membership automatically. See docs/49-M06-DARWIN-IDENTITY-REVIEW.md. CI pending; no actual identity verification, host changes or authorization. P00 NO-GO.


## CI #176 and M06-05C2 system group classification
CI #176 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47337733151 at a47e924428c5b261d94d88818d97f65433df4368: eight jobs passed, RustSec remains blocking; macOS 145057313061, Ubuntu 145057313134, Windows 145057313370 each 28 Darwin identity PASS lines. Strict offline M06-05C1 accepted. Add separate diagnostic policy for explicitly mapped everyone=12/localaccounts=61 supplementary overlap only, deny universal primary GID, private overlap and original unsafe cases; retain strict caller, actual hosted group mapping observation read-only. See docs/50-M06-DARWIN-SYSTEM-GROUPS.md. New CI pending; no actual account, permission or service change, no approval authority. P00 NO-GO.


## CI #177 and M06-04D2 native readiness regression
CI #177 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47340540686 at 34256d7015ceb5a5bcc8eb6847e9989677f0bfa8: seven jobs passed; Go identity 42 PASS markers per platform and actual macOS everyone/localaccounts mapping PASS, M06-05C2 offline accepted. Linux 145066925314 direct lifecycle failed at initial wmctrl -l exit 1; root cause not fully established. RustSec 145066925708 strict exit 1, no waiver. Require both successful manager and empty client-list readiness within bounded polling, retain stderr evidence and add five mocked tests without relaxing actual close acceptance. See docs/51-M06-NATIVE-READINESS.md. CI pending; M06-05D deferred until regression recovered. No host or app/lock changes, P00 NO-GO.


## CI #178 and M06-05D1 protected path evidence
CI #178 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47342565592 at 5bc0726e51779c29425374b589e4fa01775b8add: eight jobs passed, Linux 145073902479 five readiness tests, ten CLI denials, thirteen WebView and two direct normal close cycles; M06-04D2 accepted. RustSec 145073902151 strict exit 1/no waiver. Add pure Go complete role-bound asserted path review for proposed service-v1 layout, exact mode/owner/GID/kind/ACL/stability, single-link digest-pinned binary, private state; all authority false. See docs/52-M06-PROTECTED-PATH-REVIEW.md. New CI pending; no filesystem or host changes. P00 NO-GO.


## CI #179 and M06-05D2 hosted Darwin filesystem observation
CI #179 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47344275793 at adbfe7dcbec385dff9a61dd58f746b27519d3e6b: eight jobs passed; Go macOS 145079794179, Ubuntu 145079794172, Windows 145079794171 each 31 protected-path PASS markers; M06-05D1 accepted. RustSec remains blocking. Add Darwin-only unexported hosted fixture lstat/nofollow open/fstat/ACL observation and SHA256 with real filesystem rejection tests. See docs/53-M06-DARWIN-FIXTURE-OBSERVATION.md. New CI pending; no production collector, authorization, host changes or TOCTOU claim. P00 NO-GO.


## CI #180 and M06-05D3A descriptor-relative integrity experiment
CI #180 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47346434769 at 5492b5e364de914ef594a2d186d660071b7d0256: eight jobs passed; macOS 145087255451 real fixture observation seven denial subcases and ACL presentation passed. D2 accepted; RustSec remains blocking. Add separate Darwin+cgo hosted descriptor-relative openat experiment, native FD ACL absence candidate corroborated by path checks, root/leaf metadata and digest rechecks, deterministic after-open replacement/mutation tests and actual descriptor ACL controls. See docs/54-M06-DARWIN-DESCRIPTOR-OBSERVATION.md. CI pending; not full TOCTOU defense or production authorization. P00 NO-GO.


## CI #181 and M06-05D3A1 Darwin ACL capability compatibility
CI #181 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47352710675 at d481c3f7d8e5a7b02448cfcbca6572985d307fe0: seven jobs passed; macOS Go 145109073723 failed native C compilation (undeclared _PC_ACL_EXTENDED); D3A native tests not run. RustSec remains blocking. Replace unavailable selector with fgetattrlist fixed-size ATTR_VOL_INFO|ATTR_VOL_CAPABILITIES, require exact response length plus valid/supported VOL_CAP_INT_EXTENDED_SECURITY on descriptor. Retain all ACL controls and mutation tests; no security waiver. See docs/55-M06-DARWIN-ACL-CAPABILITY.md. New CI pending; P00 NO-GO.


## CI #182 retry and M06-05D3B independent pin/late mutation
CI #182 retry https://github.com/jason22432150/ci-fleet-spec/actions/runs/47356650786 at 0802a57e9dfa98d8c123b078b810d6069f4b2d75: seven jobs passed, ARM64 desktop cancelled, RustSec strict exit 1; macOS Go 145177028431 nine descriptor subcases and direct FD ACL control PASS, D3A/A1 accepted. Add separate independently pinned hosted binary observation and deterministic after-hash mutation tests; preserve all early tests, deny authority, document residual path/ancestor/post-return races. See docs/56-M06-PINNED-DESCRIPTOR-OBSERVATION.md. CI pending; no host changes or waiver. P00 NO-GO.


## CI #183 and M06-05E1 fresh-install preview
CI #183 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47373836309 at 44ecf127fde333b0760bf049de67cd6383524d4d: eight jobs passed; macOS 145183563063 nine late-mutation subcases and prior descriptor/ACL tests PASS; ARM64 desktop restored; D3B hosted accepted, RustSec remains blocking. Add pure Go fresh install precondition preview for exact protected ancestors, absent namespace/plists/labels/overrides, separated identities and distinct pins; conceptual steps only, all authority false. See docs/57-M06-DARWIN-INSTALL-PREVIEW.md. New CI pending; no host changes, real reservation, installation or registration. P00 NO-GO.


## CI #184 and M06-05E2 offline install transaction
CI #184 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47376128764 at 463e2801bd0e06e89803832f9f57f28eb8e63e20: eight jobs passed; Go Ubuntu 145191580491, macOS 145191580721, Windows 145191580875 each 27 install-preview PASS markers; E1 accepted. RustSec remains blocking. Add mutex/ID/revision-bound in-memory observation transaction, pinned two-role layout review, terminal hold on current unsafe evidence, stale and concurrent update regression; no install/register/cleanup authority or actual persistence. See docs/58-M06-INSTALL-TRANSACTION.md. CI pending; P00 NO-GO.


## CI #185 and M06-05E3 disabled registration review
CI #185 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47382050011 at 86489bbb49c1866d350dee23cc0a2bd99adc310c: eight jobs passed; Go macOS 145212506234, Ubuntu 145212506263, Windows 145212506219 each 17 install transaction PASS markers; E2 offline accepted. RustSec remains blocking. Add revision-bound exact retained staged claim and disabled candidate XML/absence/override review, terminal hold on unsafe current input, native plutil syntax-only fixture tests. See docs/59-M06-DISABLED-REGISTRATION-REVIEW.md. New CI pending; all authority false; no launchctl or host mutation. P00 NO-GO.


## CI #186 and M06-05F1 offline lifecycle model
CI #186 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47385116213 at d0ee6b332959c4b4d4bff1af34b41ca269616674: eight jobs passed; macOS 145223287070, Windows 145223287135, Ubuntu 145223287343 each 23 disabled-registration PASS markers; native candidate plutil both PASS, E3 offline accepted. RustSec remains blocking. Add independent role lifecycle observation state, revision/identity/pin binding, terminal hold and normal exit assertions, deny PID/instance reuse and all actual authority, race tests. See docs/60-M06-OFFLINE-SERVICE-LIFECYCLE.md. New CI pending; no real background service or host change. P00 NO-GO.


## CI #187 and M06-05F2 hosted process integration
CI #187 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47387036731 at 9bd34b0d5209a426e196667d6ccd7f428f9723b0: eight jobs passed, macOS 145230015857 Ubuntu 145230015940 Windows 145230015624 each 22 lifecycle PASS markers, F1 accepted offline. RustSec remains blocking. Add distinct inert hosted probe builds and Go integration of actual owned child waiting, Agent SIGKILL hold and independent Controller SIGTERM exit zero on macOS/Linux. See docs/61-M06-HOSTED-SERVICE-PROCESS-INTEGRATION.md. CI pending; no native service manager or host changes; P00 NO-GO.


## CI #188 and M06-05F2A workflow insertion repair
CI #188 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47390653516 at 2c28c1969baa508a6a14c6d745b6899b3c9535b3: recorded push failure, zero jobs, malformed workflow from replacement-string interpolation (truncated test regex and duplicated suffix). Reconstruct from CI #187 baseline with literal single-step insertion and exact inverse comparison. See docs/62-M06-HOSTED-WORKFLOW-INSERTION-REPAIR.md. Native tests not yet executed; no waived security checks. New CI pending; P00 NO-GO.


## CI #189 retry and M06-05G offline integration
CI #189 retry https://github.com/jason22432150/ci-fleet-spec/actions/runs/47392209410 at f401b05425f33e25a866c2fd4498a13a9cd2ce85: seven jobs passed, ARM64 desktop cancelled, strict RustSec failed. macOS 145484068370 and Ubuntu 145484108329 raw logs actual owned child SIGKILL hold and SIGTERM exit zero PASS; F2/F2A hosted POSIX accepted. Add private lifecycle attached after disabled registration review, original pin binding, unified revision fence on all mutations including role holds, atomic aggregate snapshot, transaction hold invalidation and concurrent regression. See docs/63-M06-INSTALL-SERVICE-INTEGRATION.md. CI pending; no host operations, real service readiness or admission. P00 NO-GO; draft PR #1 unmerged.


## CI #190 and M06-06A Linux systemd preview
CI #190 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47461223646 at c2dc5fb0412e1d26e9a7bf53163e1bdaa0d7e1ad: eight jobs passed, ARM64 desktop restored, Go macOS 145486965492 Linux 145486965538 Windows 145486965761 each four InstallServiceReview PASS markers, POSIX pair PASS. M06-05 14/14 offline substeps accepted; actual deployment not verified. RustSec remains blocking. Start M06-06 with exact inert systemd unit fixtures and hosted Linux syntax-only verifier, cross-platform denial tests. See docs/64-M06-SYSTEMD-PREVIEW.md. CI pending; no install/start/host changes; P00 NO-GO.


## CI #191 and M06-06B Linux identity policy
CI #191 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47462226035 at 222ba60aa63f04bac5180fca94de9fb6ac9f74ef: eight jobs passed; Go macOS 145490295734 Linux 145490295797 Windows 145490295813 each 38 systemd preview PASS markers, native Linux controller/agent syntax-only PASS; A accepted offline. RustSec remains blocking. Add Linux-specific asserted two-role private-group/no-supplementary-membership identity review, explicit login/password/privilege assertions and 29 denial cases; no native account reads or changes, no authority. See docs/65-M06-LINUX-IDENTITY-REVIEW.md. CI pending; P00 NO-GO.


## CI #192 and M06-06C1 Linux protected paths
CI #192 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47466870493 at d4940bccf28ee3edb2fec5b4b073d4e170b854fe: eight jobs passed; Go Windows 145505736057 Linux 145505736081 macOS 145505736148 each 31 Linux identity PASS markers; B accepted. RustSec remains blocking. Split C into asserted protected paths/native fixture/unit override review. Add exact Linux executable/state layout, ACL/xattr/capability/mount assertions, original pin and role identity review with 30 mutation subcases. See docs/66-M06-LINUX-PROTECTED-PATHS.md. CI pending; no native host verification or installation; P00 NO-GO.


## CI #193 and M06-06C2 Linux descriptor fixture
CI #193 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47469874408 at ff820472950d1814b8626c97981e0f46766a3fed: eight jobs passed; Go macOS 145515586472 Windows 145515586473 Linux 145515586496 each 35 Linux path PASS markers; C1 accepted. RustSec remains blocking. Add hosted-only Linux openat/descriptor flistxattr/pinned bounded hash and final metadata checks, actual access/default ACL controls and 15 denial subcases; limited evidence distinct from production mount/ACL claims. See docs/67-M06-LINUX-DESCRIPTOR-FIXTURE.md. CI pending; P00 NO-GO.


## CI #194 and M06-06C2A fixture repair
CI #194 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47470937547 at 64e234d3ffae7ce5219ee8a4052d3ae2f1e26eda: seven jobs passed, Linux 145519052435 failed user_xattr/xattr_after_hash setup (permission denied), 13 other denial subcases and native stable/ACL controls passed. RustSec remains blocking. Repair test-only xattr writes by temporary owner write permission and exact mode restoration, verify value, add same-descriptor xattr detection/removal control; no observer or workflow changes. See docs/68-M06-LINUX-XATTR-FIXTURE-REPAIR.md. C2 not accepted until new CI; P00 NO-GO.


## CI #195 and M06-06C3 systemd vacancy review
CI #195 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47471950548 at 689d111b4b00eae91cc99dbb5d64975824cf3741: eight jobs passed; Linux 145522367858 18 native fixture PASS markers, all 15 denials and xattr/ACL controls pass. C2/C2A accepted. RustSec remains blocking. Add exact asserted systemd lookup vacancy contract for both roles, 13 roots x 9 slots, manager/alias/incoming activation assertions and 25 denial subcases. See docs/69-M06-SYSTEMD-VACANCY-REVIEW.md. No live manager or filesystem mutation; CI pending; P00 NO-GO.


## CI #196 and M06-06D Linux install/lifecycle integration
CI #196 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47472593848 at 9caa3018a1767b7adf60b99a054c18c083f0b380: eight jobs passed; macOS 145524472480 Linux 145524472856 Windows 145524473105 each 28 systemd vacancy PASS markers; C3 accepted. RustSec remains blocking. Add two-namespace offline Linux install transaction, repeated vacancy and both role layout/pin review, exact staged recheck, private lifecycle and outer revision fence including error holds, terminal transaction hold, 20 denial subcases and concurrency tests. See docs/70-M06-LINUX-INSTALL-LIFECYCLE.md. New CI pending; actual install/activation unverified, no host changes, P00 NO-GO.


## CI #202 and M06-08 offline acceptance
CI #202 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47488546710 at 6bdce3993cc7a40b89e95f1197e27b11afe14ce6: eight of nine jobs passed; Go Windows 145575741196, macOS 145575741317, Linux 145575741322 each 12 WindowsInstallTransaction PASS markers. M06-07D offline acceptance only. Strict RustSec remains blocking. M06 offline service model substeps accepted, not formal M06 deployment. Review critical missing Controller/Agent entrypoints, persistence, authenticated IPC, P00 live trust and real hybrid routing; next proposed M02-R1 credential-free local Controller integration instead of further standalone policy. See docs/75-M06-OFFLINE-ACCEPTANCE.md. Original Alpha gates remain unchanged. P00 NO-GO; draft PR #1 unmerged.
