# P00 Native Runner 前置驗證

固定官方 actions/runner v2.338.2（2026-12-01 核對 releases/latest 與 tag v2.338.2 的資產 digest、size 和 release notes；最新 release 不保證已向該 repository rollout）。來源：https://github.com/actions/runner/releases/tag/v2.338.2 。不散布上游二進位，不安裝全域服務。

## 無憑證預檢

在 ci-fleet-spec 根目錄執行 `go run ./cmd/p00-native-preflight -describe` 取得目前 Go process 的 OS/arch、官方 URL、版本、SHA-256 與長度。支援 macOS arm64（首批驗收）、macOS x64（額外診斷，不替代 ARM64 gate）、Linux x64、Windows x64。此處不判斷 Rosetta、實體 CPU、SDK、OS 最低版本或 rollout，不能把 Go process architecture 當作完整主機驗收。

從輸出指定的官方 URL 下載 archive 至新的私人目錄（勿放入 repo），再執行 `go run ./cmd/p00-native-preflight -archive /absolute/path/to/archive`。Windows PowerShell 使用自己的絕對路徑。程式只讀檔、核對長度與 SHA-256，不解壓、不執行、不連 GitHub、不使用 PEM、不安裝 service、不建立資源。archive_verified=true 僅代表當次內容校驗；不能保證日後使用的檔案不被替換。解壓前應重新驗證並使用受控私人 staging 目錄。

## 下一階段實機 gate（尚未完成）

1. 首批 macOS ARM64：獨立非 admin/non-root Runner OS 帳號與新目錄。Intel Mac 可先做 x64 診斷，不能取代 ARM64 驗收。核對 uname、Rosetta 與 Xcode/工具鏈（若需編譯）。管理者確認 Runner 帳號不能讀取管理者 PEM、SSH、keychain、管理 socket。不可將私鑰交給 Runner 帳號或放入工作目錄。
2. 受控官方 archive staging、校驗、解壓到本次唯一目錄。Runner 只執行受信任的私人 sandbox 工作；禁止 public repo、外部 PR、任意 checkout 或部署。Native 不是 VM 隔離。
3. 官方 v2.338.2 Runner.Listener CommandSettings.cs 接收 ACTIONS_RUNNER_INPUT_ 前綴並移除環境變數，JitConfig 是 secret argument；後續以最小環境和短效本地 handoff 傳送 ACTIONS_RUNNER_INPUT_JITCONFIG，避免出現在 shell command/argv/sudo log。仍需驗證 env 可見性、診斷日誌、程序樹與 OS ACL，不能宣稱記憶體清零或同權限惡意程式隔離。參考 https://github.com/actions/runner/blob/v2.338.2/src/Runner.Listener/CommandSettings.cs 及 src/Runner.Common/Constants.cs。官方 run.sh 會進行 restart/exit 處理，PoC 尚未決定 listener 啟動及停止包裝，先測真實 exit 語義，不把 wrapper exit 0 當 job 成功。
4. 先做未派送工作時的啟動、online 觀測、停止、確認程序結束及 offline/nonbusy 清理，再啟用一個固定、無 secrets/checkout/部署的 manual fixture。明確批准 workflow 啟用與 dispatch；真實 job acquisition、ack、ephemeral process exit、GitHub job result 和 0→1→0 各自驗證。異常保留已知名稱/ID，不重試未知 mutation 或刪除 busy 資源。

本階段不啟動本地 Runner 或修改 sandbox workflow，也不請求新 App 權限。後續真正啟動須通過實機帳號與憑證隔離 gate。

## CI #17 已通過
三平台實際 logs 確認 TestPinnedRunnerPackage、TestRunnerArchiveBytes、TestRunnerArchiveFile 與 SDK 回歸測試通過：https://github.com/jason22432150/ci-fleet-spec/actions/runs/46610456798 。可執行無憑證 -describe，搭配 uname -m、go env GOOS GOARCH 及 macOS sysctl -n hw.optional.arm64 / sysctl -in sysctl.proc_translated 確認主機與程序架構（不支援的 sysctl key 可回報 unavailable）。下載指定官方 archive 後用 -archive 校驗。此階段不解壓、不啟動 Runner、不建立帳號、不改權限、不派送 workflow。CI 測試使用合成資料，不代表真實 archive 或 Native 執行已通過。符號連結測試依 OS 能否建立 symlink 而定。

## 操作者架構識別（2026-12-01）
uname x86_64、Go darwin/amd64、兩個 Apple Silicon/Rosetta sysctl unavailable；正確選擇 actions-runner-osx-x64-2.338.2.tar.gz。先進行現有 macOS x64 診斷，不取代 ARM64 正式驗收。下一步將官方套件下載至 mktemp 建立的私人目錄，以 -archive 驗證；只需回傳目錄位置和校驗 JSON，不提供憑證。尚未解壓或啟動 Runner。

## 操作者實際 archive 校驗（2026-12-01）
macOS x64 v2.338.2 實際套件 archive_verified=true、native_execution_verified=false。先完成 x64 路徑；使用者要求在需要 ARM 實機時再通知，ARM64 gate 仍保留。下一步建立獨立 Standard 帳號（建議短名稱 cifleet，非 admin），使用該帳號登入並確認身分。管理者需檢查該帳號無法讀取管理 PEM、SSH 等資料；勿給 Runner 帳號 PEM，勿加入 sudoers。以受控私人目錄重新校驗官方套件後，才做無憑證 version smoke。先不註冊 Runner、不派送 workflow；不要把 version smoke 當成 online 或工作執行驗收。

## 專用帳號初步驗收（2026-12-01）
操作者已建立 cifleet（UID 502、staff、非 admin），sudo -u cifleet id 成功，獨立 home /Users/cifleet。Home 顯示 ACL 存在，不可僅依 mode 或群組宣稱隔離。下一步以 cifleet 身分檢查現有管理 PEM 不可讀、存在的 SSH/keychain 目錄不可讀或搜尋，並確認無額外 sudo 授權；不存在的資料須標示 absent。若有存取權或檢查不明確，停止，不放寬 ACL 或修改 sudoers。通過後只將已校驗的官方 archive 複製至新的 cifleet 私人 staging 目錄，重新比對固定 SHA-256，以 cifleet 身分解壓並使用最小環境執行 ./bin/Runner.Listener --version。只輸出版本，不提供任何 JIT/PEM/token、不註冊、不派送 Workflow。此為 credential-free binary 啟動診斷，非完整 Native/安全驗收。官方 v2.338.2 Runner.cs 的 version 分支會回傳版本並結束：https://github.com/actions/runner/blob/v2.338.2/src/Runner.Listener/Runner.cs 。

## 管理憑證路徑與 sudo 檢查（2026-12-01）
操作者回報 cifleet UID 502、PEM 不可讀、SSH/Keychains 目錄 read/search 檢查為不可存取，sudo -l -U cifleet 明確不允許。目錄存在性未獨立回報，缺少目錄不得視為保護證據；不是完整 S04 或所有 ACL、IPC 的驗收。允許下一階段無憑證 version smoke：重驗既有 v2.338.2 x64 archive，僅以 stdin 複製 archive bytes 至 cifleet 新建的 0700 私人目錄（不交付管理憑證）；以 cifleet 身分檢查固定長度及 SHA-256、解壓至新子目錄，再以最小 env 執行 bin/Runner.Listener --version。預期 2.338.2，回報新目錄與 exit 結果。不以 root 解壓，不執行 config.sh/run.sh、不註冊、不認領工作、不派送 workflow。版本成功不代表實際 online 或 CI 工作通過。ARM64 仍後續驗收。

## macOS x64 二進位 smoke 通過（操作者回報，2026-12-01）
已校驗與解壓至 /Users/cifleet/p00-runner.upu5uycy，UID 502，Runner.Listener --version 回傳 2.338.2，PASS。此僅為無憑證執行，未註冊或上線。

## Synthetic handoff（CI 待通過）
新增 cmd/p00-native-handoff：先驗證非 root cifleet 身分、0700 且 cifleet 擁有的 p00-runner.* stage 與 helper（不允許 helper symlink），僅接受固定測試字串，經 stdin 輸入，以 syscall.Exec 啟動相同 helper 的 probe-child，檢查精確的 HOME/USER/LOGNAME/PATH/ACTIONS_RUNNER_INPUT_JITCONFIG 環境且不在 argv 或檔案寫入值。子程序移除變數後只回報 synthetic_handoff、minimal_environment、dedicated_identity true、live_jit false。此階段禁止任何真正 JIT config、Runner registration、workflow 或 sudoers 修改。實機測試須先等 CI 通過；管理者建置 helper 並僅以 stdin 複製二進位至既有私有 stage、chmod 700，執行 sudo -H -u cifleet /usr/bin/env -i ... helper -probe，以 printf 傳固定非秘密字串。不能宣稱 env 對同 UID/root 不可見，沒有持久化或完整 ACL/IPC 隔離。後續整合 live 模式與程序停止/Online 驗證；ARM64 後續通知。

## CI #18 已通過（2026-12-01）
三平台實際 logs 確認 TestNativeHandoffRead、TestNativeHandoffEnvironment、套件與 SDK 回歸測試及 module verification 通過：https://github.com/jason22432150/ci-fleet-spec/actions/runs/46616824311 。允許 x64 本機合成 handoff 測試。先 sudo -v，後續 stdin 傳輸使用 sudo -n，檢查 stage owner/mode，以 noclobber 建立 helper，不覆蓋既有檔案。只使用固定非秘密字串；不啟動 Runner、不派送工作。實際跨帳號 exec、真實 JIT、Online、S04、記憶體隔離仍未驗收。ARM64 實機 gate 保留。

## 合成 Handoff 實機通過（2026-12-01）
操作者回報 synthetic_handoff、minimal_environment、dedicated_identity true，live_jit false。實際 x64 跨帳號固定字串傳遞與最小環境成功，不代表真實 JIT 或完整隔離。

## 合成程序管理（CI 待通過）
同一 Go command 新增 -process-probe／-process-child，另編譯並以 noclobber 安裝 p00-native-supervise（原 p00-native-handoff 保留）。只接受原固定合成字串，啟動相同 helper 的直接子程序，以 readiness marker、SIGTERM、stop acknowledgment、Wait 確認停止；逾時/異常強制終止並回收直接子程序。20 秒整體上限、5 秒優雅停止等待；測試包含異常及逾時。CI 通過後才以 cifleet 身分在原 stage 執行。預期 process_started、process_ready、stop_signal_sent、process_exited、graceful_stop true，live_jit false。不啟動官方 Runner、不使用憑證、不觸發 workflow；不宣稱子孫程序、root/同 UID、崩潰恢復或完整 S04 已驗證。ARM64 後續通知。

## CI #19 已通過（2026-12-01）
三平台 CI 成功：https://github.com/jason22432150/ci-fleet-spec/actions/runs/46617689575 。實際 macOS ARM64 logs 確認 TestNativeProcessSupervision 六案例 ok、bad、early、ignore、noack、silent 全數通過；三平台 Handoff、套件、SDK 回歸與 module verification 通過。允許現有 x64 stage 以 cifleet 執行合成 -process-probe，先 sudo -v，使用 sudo -n、0700 owner 檢查、noclobber 安裝新 p00-native-supervise，不覆蓋原 helper。只傳固定非秘密字串。尚未驗證真實 Runner/JIT、Online、子孫程序隔離、崩潰恢復或完整 S04；不派送 workflow。ARM64 實機 gate 保留。

## 合成程序管理實機通過（2026-12-01）
五個 true、live_jit=false，已確認直接子程序啟停與回收。

## 真實 Idle Native JIT（CI 待通過）
新增 p00-native-idle helper 與 SDK -allow-idle-native-jit <helper> 模式。僅 darwin/amd64、指定 sandbox、group 1、App scoped token、明確同意且獨占無 workflow/jobs/其他操作者。以 cifleet 重新驗證 archive 並建立全新 idle-runner 目錄，先驗證版本，再建立遠端資源。不可覆蓋舊 helper/目錄。管理者先 sudo -v，需確認 sudo 不會記錄 stdin（log_input/iolog）；不傳 PEM/token 到 Runner。JIT 透過 stdin 單行，EOF 停止；官方 Runner.Listener run 使用最小環境。官方程式會寫入認證檔案，idle-runner 必須保持私人，測試後保留供受控清理，不輸出診斷內容。REST exact ID/name online nonbusy、程序退出、offline nonbusy、scope/SDK 身分/無工作統計均確認後才清理本次 Runner 和 Scale Set。任何未知/錯誤保留資源，不盲目重跑。100 秒 idle 上限、40 秒 SIGTERM grace（逾時強制停止直接子程序）；此限無工作測試，不適用 busy job、子孫程序或崩潰恢復。CI 通過才提供實測指令，ARM64 另驗收。

Idle 專用 Scale Set 另設 DisableUpdate=true，fresh GET 確認後才允許 JIT 啟動；其他既有模式不變。管理 subprocess 加上外層 context 與 pipe WaitDelay；逾時不代表已清理本機 listener，保留遠端資源。補上 hook 失敗、退出證據不足、退出後 busy 禁止清理測試。兩輪 CI 都需核對，以最新 commit 為準。

## CI #21 已通過（2026-12-01）
三平台 logs 核對 TestIdleNativeGuards、TestIdleJITHookCleanupGuard 四案例及既有回歸/module verification 通過，macOS process 六案例通過：https://github.com/jason22432150/ci-fleet-spec/actions/runs/46620126577 。#20 已取消。Sandbox main tree 無正式 workflow，runs total=0，仍須確認 runner/workflow registry 與獨占性（connector 無法取得兩個端點）。先安裝新 p00-native-idle helper（不覆蓋、不執行），並以 sudo -ll -u cifleet 等唯讀資訊檢查管理者適用 sudo Defaults/tags 是否啟用 log_input/log_stdin/log_ttyin/LOG_INPUT 或額外 I/O plugin；不可僅依預設值判定。若有記錄或未知則不傳真實 JIT。使用者確認無其他操作者/工作，待檢查通過才允許 SDK live 模式；不單獨執行 -idle-prepare（SDK 自行一次性準備）。保留原 staging 與失敗證據，不變更 sudoers、不索取秘密、不派送 workflow。ARM64 仍延後。

## Idle Helper 安裝與 sudo 前置檢查（操作者回報）
p00-native-idle 已正確安裝至既有 stage（cifleet:staff、0700），不需要重裝。sudo 1.9.17p2、PTY 啟用、全域輸出未顯示 log_input/log_stdin/log_ttyin 開啟；log_passwords 本身不會開啟 I/O logging。cifleet 無 sudo 權限。先前 -ll -u 用法回傳 usage；改用目前管理帳號 sudo -l，核對適用 Defaults、特定 command tags/Defaults 及實際命令許可，避免只憑全域 sudo -V 判定。禁止修改 sudoers 或關閉 PTY，未知/有輸入記錄時不傳真實 JIT；仍需使用者確認 sandbox 獨占且無其他工作。ARM64 仍後續驗收。

## sudo 政策前置檢查（操作者回報，2026-12-01）
管理者 sudo -l 顯示一般 env_reset/env_keep/lecture_file/!log_allowed 及 (ALL) ALL，未顯示 log_input/log_stdin/log_ttyin 或 LOG_INPUT。與先前 sudo -V 結果合併，未見啟用 sudo 輸入記錄的證據；!log_allowed 只涉及允許命令事件日誌，不等同關閉所有 I/O logging。不是對所有 include、特定命令或第三方監控的完整稽核。不修改 sudo 設定。可在使用者明確確認 sandbox 獨占、無其他 Runner/workflow/工作且無其他輸入記錄機制時執行一次 idle live probe。既有 helper 不必重裝，先 git pull --ff-only、在 poc/sdk 執行 sudo -v 與已提供的 -allow-idle-native-jit 絕對路徑模式，管理程式不得以 root 執行。SDK 自動準備新目錄；不單獨 prepare。失敗時保留證據，不重試、不貼私鑰、JIT、認證檔或 _diag。真實上線與安全回收仍待驗收；ARM64 後續通知。

## 首次真實 Idle JIT：Online 成功，停止未確認（2026-12-01）
Set ID 5、ci-fleet-p00-empty-867d5ad0bc70e685bf1efb1e；Runner ID 3、fleet-p00-jit-867d5ad0bc70e685bf1efb1e。操作者回報 native helper stop not confirmed; retain resources，exit 1。依 ca0be4c 程式，此錯誤在 REST 已核對 exact ID/name online、busy=false 並關閉 stdin 後 cmd.Wait 回傳錯誤才會發生，故已取得真實上線證據；程序退出、offline、清理未證實，未走刪除路徑。Sandbox runs=0，connector 無法取得 runner REST。不得重跑或刪除資源/目錄。先查 cifleet PID/PPID/comm（不輸出 argv/env）、原 -inspect-set 唯讀 exact name、Runner UI 狀態；若需診斷只回報 _diag 固定非秘密 marker 是否存在，不貼原始日誌或認證檔。可能涉及 sudo PTY EOF 傳遞、SIGTERM、逾時或非零退出；目前 stderr 被丟棄且 Wait 錯誤合併，無法確診，需補明確 stop protocol 與安全分類測試。先保存 /Users/cifleet/p00-runner.upu5uycy/idle-runner，確認本機停止及遠端 identity/nonbusy 後才評估本次精確 ID 回收。ARM64 後續驗收。

## 首次停止異常後續（CI 待通過）
操作者 ps -U cifleet 未見 Runner.Listener/Worker/helper，僅 OS services；idle-runner 權限 0700。Set ID 5 存在，statistics_zero=false，尚未確認 busy 或 offline，不刪除。新增 -inspect-runner-id 搭配 -inspect-set 輸出詳細統計及 exact runner REST 身分/狀態。停止改明確 P00_STOP_V2 frame、不依賴 EOF，保留管道至 helper 結束；固定 schema 回報 reason/exit code/forced，拒絕舊版、不完整、強制停止證據。不輸出 raw logs。新 basename p00-native-idle-v2 避免誤用舊 helper，後續重試需全新 stage；原目錄保留。另有 -idle-protocol-probe 僅合成字串測跨 sudo 兩段協議。先等 CI、讀取本次 set/runner 詳情，再評估精確回收；無真實重試、無遠端刪除或工作派送。根因未確定、ARM64 延後。

## Stop V2 hosted CI verification — 2026-12-01
CI #22 https://github.com/jason22432150/ci-fleet-spec/actions/runs/46626025935 at 39ba999fc7a5bec695b679ce1da2f87f85f5a0e4 completed success on Ubuntu amd64, Windows amd64, macOS 15 arm64. Job logs individually confirm TestNativeStopFrame, TestIdleStopEvidenceV2, TestIdleNativeGuards, TestIdleJITHookCleanupGuard (all four cases), TestInspectNonzeroStatistics, race regression suites, go vet and all modules verified. macOS native package tests passed. Hosted offline tests are not local sudo protocol or live JIT stop validation. Next read-only inspect set 5/runner 3; preserve stage and all resources; no live retry or deletion. Original failure cause remains unknown.

## 殘留資源確認與專用回收（CI 待通過）
實測 set 5/group1 所有 jobs=0、busy=0、registered=1、idle=1，runner 3 exact name offline/busy=false。新增僅本次固定 ID/name 的 -allow-recover-first-idle-incident，須同時 -confirm-local-runner-stopped、sandbox App/group1、token exchange 明確同意，不可和其他模式並用。操作者先即時確認 cifleet 無 runner/helper/worker、獨占無其他工作或重啟。fresh scope、唯一 set、SDK runner ID/name/association、最新 stats、REST offline/nonbusy 後才允許一次 runner DELETE；確認 name absent、scope、set fresh empty 後才一次 set DELETE，確認 absent。transport 禁止 create/JIT/session/job；不盲重試或刪除本機資料。模擬測試涵蓋 busy/online/unknown/identity/assigned/scope/ambiguous/非空等。CI 通過後才提供一次性實測指令；V2 synthetic/real stop 仍未驗收，ARM64 延後。

## CI #23 回收模組通過（2026-12-01）
三平台實際 logs 核對 TestResidualRecovery 十案例、TestResidualTransport、V2/inspection/JIT/App 回歸與 module verification 通過：https://github.com/jason22432150/ci-fleet-spec/actions/runs/46630306555 。僅允許操作者即時確認本機無 runner/helper/worker、無並行操作或重啟後，明確批准 -allow-recover-first-idle-incident -confirm-local-runner-stopped，回收固定 ID 3/5。程式重新確認遠端資料再各執行一次刪除；結果不明停止、不重試。尚未執行真實回收，保留舊 stage，不啟動新版 Runner；原停止原因未知，V2 合成與真實實測、ARM64 仍待完成。

## 第一次殘留資源回收實測通過（2026-12-01）
操作者重新確認 cifleet 僅 OS services，回收結果 set_id=5/runner_id=3、identity_verified/offline_nonbusy_verified/runner_removed/runner_absent/set_empty_verified/set_removed/set_absent 全 true。已實際回收本次遠端資源，不再重跑 incident recovery；保留舊本機 stage 及私人認證資料，不重用或輸出。原 graceful stop 未通過且根因未知。下一步建立新的 cifleet 0700 stage，只複製舊 archive.tar.gz（不複製 Runner 或認證資料），以 noclobber 安裝 p00-native-idle-v2，執行 -idle-protocol-probe：固定合成字串、等待 P00_PROTOCOL_READY_V2、傳 P00_STOP_V2，保持 stdin open 到 helper exit，驗證 exit 0、explicit_stop=true/live_jit=false。此步無真實 JIT/遠端資源操作/工作。保留新 stage path 供後續正式 retry；SDK 屆時重新校驗 archive 並建立全新 idle-runner。真實 V2 stop、工作、舊本機資料清理、ARM64 尚未驗收。

## Stop V2 合成本機驗收通過（2026-12-01）
操作者在全新 /Users/cifleet/p00-runner.KW66Q2ME 編譯安裝 V2 helper、僅複製 Runner archive，回報 P00_PROTOCOL_READY_V2、explicit_stop=true/live_jit=false，shell 完成。已實測本機 sudo 下兩段合成訊息，送出明確 STOP 後管道保持開啟五秒；不是實際 Runner SIGTERM/退出驗收，也未證明第一次根因。Sandbox 仍私人、main 僅 inactive example、runs=0，CI #23 success。下一次僅使用新 stage p00-native-idle-v2，使用者確認獨占無其他 Runner/工作/操作者及 sudo 記錄設定未變，明確批准一次 live idle probe。SDK 自行重新驗證 archive/version/準備新 idle-runner，要求空 set list，建立及觀察 online/nonbusy、送 STOP、確認非強制零退出與 offline/nonbusy、依序回收 runner/empty set。不要單獨 prepare，不重用舊 stage，不派送 workflow，失敗保留資源及安全 CLI 結果、不重跑、不貼秘密。真實 V2 stop、自動回收、本機認證資料清理、工作執行、ARM64 待驗收。

## 第二次真實停止驗收（2026-12-01，CI 待通過）
Set6 / Runner4，名稱 suffix b97b71cb987b58eade310e98。實測 reason=stop_frame、started=true、stop_frame=true、exited=true、forced=false、listener_code=143、helper_code=1，依程式分支已 online/nonbusy；已收到明確 STOP、直接子程序退出，非零退出未證明 session 優雅停止或遠端 offline，故保留資源。143 符合 SIGTERM 退出碼慣例，不直接放寬成功條件。官方 v2.338.2 run.sh manual trap 轉送 SIGINT、Terminal.cs Ctrl+C cancellation、Runner.cs CtrlCHandler 與 Program.cs success cancellation；V3 改 SIGINT，保留嚴格 0 exit 及非強制條件、40s grace，新增 stop-v3/signal 證據及 p00-native-idle-v3 basename，沿用已實測的 V2 wire frame。不接受 143/130 當 graceful。回收模組改兩筆編譯期明確 incident allowlist、互斥旗標 -allow-recover-second-idle-incident，僅 ID6/4，仍需操作者即時本機無程序、獨占、scope/identity/zero jobs/offline nonbusy 後明確批准；不接受任意 ID。CI 待通過，先唯讀檢查本機/遠端，不重跑或刪除，兩個舊 stage 保留，ARM 延後。

## CI #24 V3 與第二次回收模組驗證通過（2026-12-01）
Commit 8269440d6b1a48f9cb83f28315a2c57beda144ec，https://github.com/jason22432150/ci-fleet-spec/actions/runs/46634441589 三平台 success。逐一核對 Ubuntu amd64 142597132372、macOS ARM64 142597132508、Windows amd64 142597132521 logs：TestIdleStopEvidenceV3/V2、TestIdleNativeGuards、TestSecondResidualTransport/Recovery、TestResidualRecovery 十案例、TestResidualTransport、TestIdleJITHookCleanupGuard、go vet、offline policy、SDK contract、all modules verified 通過。非真實 SIGINT 驗收。先取得最新本機程序與 set6/runner4 唯讀狀態，確認無程序、zero jobs、offline/nonbusy、獨占，再明確批准專用回收。未執行刪除、啟動或 workflow，保留兩舊 stage，ARM64 實機延後。

## 第二次殘留資源唯讀驗收通過（2026-12-01）
操作者回報 cifleet 僅 OS services；set6/group1 四種 jobs 與 busy 均 0、registered=1/idle=1、runner4 exact name offline/busy=false。CI #24 已通過。即時重新確認本機無程序、Sandbox 獨占且無重啟後，操作者可明確批准 -allow-recover-second-idle-incident -confirm-local-runner-stopped，僅移除本次固定 ID4/6，程式重新確認遠端條件。尚未回收，保留兩舊 stage，不重跑真實 JIT。V3 SIGINT 真實驗收仍待完成、ARM64 延後。

## 第二次殘留回收實機通過（2026-12-01）
操作者回報 set6/runner4 的 identity_verified、offline_nonbusy_verified、runner_removed、runner_absent、set_empty_verified、set_removed、set_absent 全 true。兩次遠端殘留回收已完成，不重跑回收旗標。Sandbox 仍私人 nonfork、未封存/停用，main 只有 inactive example，runs=0，CI #24 success。保留兩舊私人 stage；另建新 stage、僅複製已驗證 archive、編譯安裝 p00-native-idle-v3，合成 STOP frame 測試（wire frame 仍 V2）通過後才允許一次明確批准的 V3 live idle probe。操作者確認獨占、無其他 Runner/工作/操作者、sudo 記錄政策未變；SDK 自行重新驗證 archive、準備一次性目錄、確認空 set list，驗證 online/nonbusy、明確 STOP 與 SIGINT、非強制零退出、offline/nonbusy、回收 Runner/空 set。失敗保留資源、不重跑、不派送 workflow。V3 真實 SIGINT 退出、自動回收、本機認證清理、工作執行、ARM64 待驗收。

## V3 合成協議本機通過（2026-12-01）
操作者在 /Users/cifleet/p00-runner.j6KrjCIl 編譯安裝 V3 helper、複製 archive，回報 P00_PROTOCOL_READY_V2、explicit_stop=true/live_jit=false，shell 正常完成。僅確認合成 STOP 傳遞，未證明真實 SIGINT。Sandbox 仍私人、main 僅 inactive example、runs=0，CI #24 success。確認獨占、無其他 Runner/工作/操作者及 sudo 輸入記錄政策未變後，明確批准一次 live idle probe，僅使用新 stage 的 p00-native-idle-v3；SDK 自行重新校驗 archive、準備一次性目錄、確認空 set list、online/nonbusy、STOP/SIGINT、非強制零退出、fresh offline/nonbusy、依序回收 runner 與空 set。失敗保留資源不重跑，不貼秘密，不派送 workflow。舊 stage 保留，真實停止、自動回收、本機認證清理、工作及 ARM64 尚待驗收。

## V3 第三次真實 Idle JIT 完整通過（2026-12-01）
操作者回報 set7/runner5（suffix ee7bf4ea615b6cd832121943），lifecycle created/empty_verified/deleted/absent_after_delete 及 jit_generated/runner_identity_verified/offline_nonbusy_verified/runner_removed/runner_absent/native_online/native_exited 全 true。V3 程式要求 STOP、SIGINT、直接子程序退出 0、未強制停止、helper wait 成功，後續重新核對身分/zero jobs/offline nonbusy、移除 Runner 與空 set 並確認不存在，故 macOS x64 真實 idle lifecycle 自動回收首次通過。非完整 job/三平台實測；舊三個 stage 與認證資料仍保留私人，不重用或輸出。先唯讀確認本機程序與固定認證檔存在性/權限，後續另設受控 job 模式及清理；idle timeout 與 busy/error stop 不可直接用於真實工作。Sandbox runs=0，CI #24 success，無新增派送或遠端操作。ARM64 仍延後。

## 本機認證 metadata 與 Job Acquisition 離線開發（2026-12-01）
操作者 ps 僅 OS services；upu5uycy、KW66Q2ME、j6KrjCIl 三個 stage 的 idle-runner 各有 .runner/.credentials/.credentials_rsaparams，均 cifleet:0600，未讀內容，.env 未列出。三次遠端已回收，舊本機尚未清理。後續另取得明確批准，在即時程序/權限檢查後僅清理三個 exact idle-runner 子目錄，保留 archive/helper；不輸出 _diag 或認證。新增離線 single-job contract：reserved=1、sandbox/manual dispatch、指定 run ID、預定 workflow ref/unique label、單一 available 且其他 demand=0、一次 acquire、exact response、sticky quarantine、exact runner/start/completion 關聯；cleanup candidate 需 REST terminal、fenced/reaped、fresh offline/nonbusy/zero jobs，不等於可刪除。未接 live transport 或啟用 workflow，SDK 真實欄位/統計時序/provenance 仍須驗證，CI 待通過。ARM64 延後。

## CI #25 與單一工作 API 邊界（2026-12-01）
CI #25 三平台 26 案例及回歸/module verification 通過。新增 inactive p00-job.yml.example（手動觸發、指定 label、僅 macOS x64 smoke、無 checkout/外部 Action/秘密、permissions 空、2 分鐘 job timeout）、immutable commit exact workflow bytes 與 REST run/repo/head repo/attempt/path/event 驗證模型。獨立 transport 依 SDK v0.5.0 精確 queue GET capacity=1/session bearer、單次 acquirejobs POST exact ID body、禁止額外方法/ack/refresh/retry。仍未接入 live tool，需先取得可信 session/base、REST provenance 與 reservation；Actions read 權限及實際欄位待驗。尚未啟用 workflow、認領工作、刪除任何資源或本機資料。舊 stage 清理另行明確批准；CI 待通過，ARM64 延後。

補強：session/probe label 必須完全一致，已嘗試 probe 不可重新授權，新增反例。inactive workflow 改為 nonce input 並固定 ci-fleet-p00-job- 前綴，避免輸入 hosted label 而誤選雲端；後續 dispatch gate 仍需精確驗證 24 hex nonce。CI #26 由本次更新取代，尚未啟用或執行 workflow。

## CI #27 與 REST 唯讀整合（2026-12-01）
三平台 TestJobRunProvenance 12 cases、transport/Unauthorized、單工作及 idle/recovery 回歸/module verification 通過，#26 cancelled。新增獨立 job-read token：僅 Actions:read、Contents:read、Metadata:read，不含 Administration；固定 sandbox、拒絕額外權限。cmd/p00-job-read 僅明確批准憑證交換後 GET runs/workflows 與 immutable commit README，另實作 run ID/repo/attempt/event/path/SHA/immutable workflow bytes 讀取，尚未接 live acquisition。CI 待驗證，App 權限待實測；不啟用/派送 workflow、不建立 runner、不清理本機資料，ARM 延後。

## CI #28 REST 唯讀測試通過（2026-12-01）
Commit 60b0167d7f3a650f1fcdedf5d965211466e00d55，https://github.com/jason22432150/ci-fleet-spec/actions/runs/46641305767 三平台 success。核對 Ubuntu 142620862362、macOS 142620862731、Windows 142620862822 實際 logs：TestJobReadTokenScope、TestJobReadREST、TestAppScopeExchange、JobRunProvenance、SingleJobTransport/Unauthorized、Acquisition/CleanupGate、IdleStopEvidenceV3、ResidualRecovery、module verification 均通過。下一步操作者以現有本機 PEM 執行 cmd/p00-job-read，固定 sandbox commit 47690620146a8e277357cf60566626a8f7fecb14，僅交換唯讀 token 與 GET；真實 App 權限尚未驗證。未派送、認領、刪除資源或清理本機認證；ARM64 實機延後。

## 真實唯讀權限通過與工作 admission（2026-12-01）
操作者先回報 actions read not approved，批准既有 App 權限後 scope 三 true、runs_read/workflows_read/contents_read/no_runs/no_workflows 全 true。真實唯讀已驗證。新增 admission 組合：實際 REST reader adapter、session ID/owner/set/label/queue/token 綁定、poll 前後各核對 immutable workflow/run、單次 acquire、未知隔離，七個假 session/transport 案例；另新增直接子程序自然退出等待 primitive，拒絕 CommandContext kill hook、無 idle timeout/signal/kill、只證明直接子程序 reaped/exit code，非工作終態或 descendant fence。尚未接 live CLI/Runner，不能派送或認領真實工作；SDK authenticated base/bootstrap、ack/completion、持久 ownership、獨立 native supervisor、本機清理仍待完成。CI 待通過，ARM64 延後。

## CI #30 與 SDK Session Bootstrap（2026-12-01）
CI #30 三平台實際 logs：Admission 7 cases、WaitJobProcess 2 cases/guards、REST/acquisition/idle/recovery 回歸與 modules verified 通過。新增官方 SDK v0.5.0 bootstrap，精確 sandbox registration exchange/body/RemoteAuth、bounded authenticated service base、group1 單一 matching empty set/DisableUpdate=true、exact session POST/owner/body/bearer、驗證 response 後 WithHTTPClient 綁定 narrow transport，禁止 refresh/replay。七個離線案例實際 SDK + fake HTTP（含 zero message poll/replay denial）。未接 live CLI，caller 須先有可信 scoped token、獨占 reservation，持久 ownership、fresh scope、真實 response/事件時序及 native supervisor/completion/ack 尚待整合；不派送或清除資源，舊 stage 清理需明確批准。CI 待通過，ARM64 延後。

## CI #31 與工作事件／ACK（2026-12-01）
CI #31 三平台七個 SDK Bootstrap 案例及回歸/module verification 通過。新增獨立 post-acquisition event state/transport：SDK v0.5.0 忽略未知內部事件，故先 bounded wire decode 拒絕未知、available、stale、重複/亂序；核對 assignment/start/completion 與 runner；記錄 admission message ID，checkpoint callback 先保存，再 exact queue DELETE ACK；歧義隔離、不重試，cursor poll capacity=1/max12，no-message/timeout 停止。仍為離線測試合約，checkpoint 模擬非真實 fsync，durable journal、initial wire proof、SDK phase handoff、真實訊息時序及 job supervisor/cleanup 未完成；不派送/認領/清除資源。CI 待通過，ARM64 延後。

## CI #32 驗收（2026-12-01）
三平台 8 wire / 6 ACK 案例與回歸、module verification 通過。新增獨立 initial admission wire decoder 與七案例，尚未接 authenticated transport，durable journal/phase handoff 待完成；不派送、認領或刪除資源。

## CI #33 與 admission wire 整合（2026-12-01）
CI #33 三平台 success，核對 Ubuntu 142658575176、macOS 142658575435、Windows 142658575551 admission/bootstrap/event/ACK/process/REST/idle 回歸及 module verification。初始 poll HTTP response 先 bounded wire decode，七項統計必須明確存在且非 null，SDK decoded message 必須與 wire 完全一致；acquire response 檢查 count=1、exact ID，拒絕歧義與重送，event transport 需 transport-confirmed acquisition。新增實際 SDK + fake HTTP 測試（合法／未知混合／缺統計／錯 count），非真實工作認領。202 不授權 acquire。phase transition、持久 journal、job supervisor、REST terminal、清理仍待實作，嚴格 wire 合約可能拒絕真實變體。不派送、不刪除、本機 ARM64 延後。CI 待通過。

補強 401 回歸：新版 transport 直接回傳 sanitized error，不向 SDK 傳遞 401 觸發 refresh；同步修正既有測試預期，新增實際 SDK + fake HTTP poll/acquire 401 反例，禁止額外 refresh/replay。CI #34 由後續版本取代，無真實工作認領。

## CI #35 與 SDK phase handoff（2026-12-01）
CI #35 三平台 13 SDK bootstrap cases（含 401/unknown/missing/count）、wire/statistics、admission/events/ACK/REST/idle/recovery 與 modules verified，#34 cancelled。原 SDK Session transport 單向切換 admission→event gate，核對 transport-confirmed acquisition/run/label/job/request/message/session，不重建 Session、不重認領、不允許第二次切換。後續 SDK poll 使用 authenticated wire，七項統計必須存在。六個實際 SDK+fake HTTP 案例（成功、錯 Session、checkpoint 失敗、ACK 歧義、未知事件、缺統計）。尚未實作 fsync ownership journal、job supervisor、真實 terminal REST/cleanup；callback 模擬、未派送或認領真實工作，ARM64 延後。CI 待通過。

## CI #36 與單機持久 Journal（2026-12-01）
CI #36 三平台六個 SDK phase handoff cases 與回歸/modules verified 通過。新增 Darwin/Linux 私人 controller root、固定 exclusive active-slot directory、parent fsync、append-only exclusive 0600 JSON record、file/directory fsync。保存固定 repo/set/run/label/commit，POST 前 acquire_intent、transport proof 後 acquired、DELETE ACK 前 ack_intent（exact cursor/runner、monotonic event flags）。不存 secrets/URL/JIT、不覆寫、不重開續跑、不刪除；失敗保留 reservation。真實暫存磁碟＋fake transport 測試。P00 暫限 Unix journal，Windows portable tests 維持；目前 reservation 在 set/run 已存在後，尚未涵蓋 create/dispatch 前、controller root 實機隔離、斷電復原、ACK confirmation、native job supervisor、live terminal REST/cleanup。未派送或認領真實工作，CI 待驗證，ARM64 延後。

## CI #37 驗收與資源建立前 Journal（2026-12-01）
Ubuntu/macOS 實際 logs 確認 reservation/invalid root、四 admission、兩 checkpoint 案例通過；Windows portable suite 及三平台回歸/modules verified。新增共用獨占 slot 的離線 pre_create → create_intent → set_created → dispatch_intent → reserved 狀態模型，拒絕重複與亂序，寫入失敗保留 slot。確認 ID 仍由 caller 提供，非真實 API proof；尚未接 live adapter、帳號隔離、native supervisor、terminal REST/cleanup。未派送或認領真實工作，CI 待驗證。

## CI #38 與 detached synthetic supervisor（2026-12-01）
CI #38 三平台 success；macOS 142717003669、Ubuntu 142717005697 確認 TestPreCreationJournal/Failure、舊 journal；Windows 142717007974 portable suite；三平台 regression/modules verified。新增 Darwin/Linux cmd/p00-job-supervisor 固定 synthetic-only 模式：private canonical root、exclusive probe directory、launch intent fsync 後 Setsid supervisor、無繼承管理端 stdin/stdout/stderr/env、manager 退出不 wait/kill、supervisor 自然等待直接子程序並 fsync fixed evidence。測試建置實際 CLI，manager 先退出再 release child；成功/非零退出、重複啟動/非私人 root/live mode 拒絕。15 秒只限 synthetic release fixture，非真實工作 timeout。未接真實 Runner/JIT/Workflow/網路；process group leadership 非完整 containment，尚缺 descendant fence、controller/native 帳號隔離、斷電恢復、authenticated creation/dispatch、terminal REST/cleanup。Windows stub 不支援，portable suite 維持。CI 待通過，ARM64 實機延後。

## CI #39 與本機一鍵 synthetic 驗收（2026-12-01）
CI #39 macOS 142733474110、Ubuntu 142733476572 兩個 detached supervisor cases 通過，Windows 142733569785 portable suite；三平台 regression/modules verified。新增 -verify-probe：獨立 manager 退出、等待 child-ready、拒絕第二次 manager、exclusive synced pending file + atomic no-overwrite link 發布固定 release、bounded owned JSON evidence/自然退出。新增一鍵及 replay 測試，修正 release 部分寫入競態。CI 通過後由 cifleet 帳號在 Intel Mac 新私人目錄實測；無 JIT/token/workflow/網路，不碰舊 stage。僅 synthetic direct child，非完整 containment 或 job success；同帳號證據不能抵抗惡意程式，未自動清理，真實 job supervisor、terminal REST、authenticated creation/cleanup 尚待完成。CI 待驗證。

## CI #40 驗收（2026-12-01）
macOS 142747331812、Ubuntu 142747330999 的 TestDetachedSyntheticSupervisor 三案例（manager exit、invalid release、one command verification）及 replay guards、Unix journal、SDK/REST/idle/recovery/process/modules 通過；Windows 142747330474 portable regression/modules 通過，未執行 Unix supervisor/journal。下一步 Intel Mac cifleet 新私人目錄執行 -verify-probe，失敗保留證據、不重試。無真實 JIT/dispatch/acquisition/cleanup；僅 synthetic direct child，非完整 containment 或 job success。實機待驗。

## Intel Mac synthetic supervisor 實機通過與 terminal REST（2026-12-02）
操作者回報 /Users/cifleet/p00-job-probe.tMcEluK1、uid502 cifleet、manager_exited/child_ready_after_manager_exit/duplicate_launch_denied=true、live_jit=false、synthetic-job-v1、isolated_session=true、process started/exited/exit_zero=true。x64 合成實機通過，不重測；非真實 JIT 或完整 containment。CI #41 success。新增唯讀 terminal run + attempt1 jobs 查詢：exact run/SHA/path/scope、單一 native job、runner ID/name/group/label、時間順序及已知一致 conclusion；讀 jobs 後再核對 run/immutable content。SDK 綁定 completed event、exact workflow bytes、fresh evidence；REST numeric job ID 不等同 SDK request/JobID。18 REST fixture、11 binding cases，尚未接實際回收 gate 或真實工作，嚴格格式仍待 live 驗證。Native live supervisor、authenticated creation/dispatch、cleanup 尚待完成；CI 待驗證。

## CI #42 與 Native job 準備/匿名 handoff（2026-12-02）
CI #42 三平台 18 terminal REST、11 binding cases 與回歸/modules verified；Unix supervisor/journal 通過，Windows 未執行 Unix 部分。新增 bounded LF+EOF 匿名 pipe、synthetic detached supervisor 直接測試，不把秘密放 supervisor argv/env/disk/log，不重試或 kill。-prepare-native 僅 fresh cifleet-owned macOS amd64 p00-job-stage.XXXXXXXX、固定 archive SHA/size、exclusive job-runner 解壓、官方 --version、listener digest、synced evidence。內部 native command/natural wait adapter 已實作 stage/digest、exclusive launch intent、JIT 僅 official child env、直接子程序 exit evidence；尚無 live CLI（-supervise-native 仍拒絕），需後續 authenticated acquisition/JIT ownership/controller launch intent 接入。實際 archive prep/real listener launch 尚未驗收，hosted macOS ARM 僅合約測試，非完整程序樹隔離；沒有真實派送/認領/刪除，舊 stage 不動。CI 待驗證。

## CI #43 驗收與 Native preparation 實機關卡（2026-12-02）
CI #43 三平台 success；macOS 142803618399、Ubuntu 142803618975 實際 logs 確認十個 handoff、三個 synthetic supervisor cases；macOS NativeJobCommandContract 通過。Windows 142803619056 portable suite；三平台 29 terminal cases、SDK bootstrap/phase、idle/recovery/modules 通過。下一步 Intel Mac fresh cifleet stage 執行 credential-free -prepare-native，僅複製 p00-runner.j6KrjCIl 已驗證 archive，保留舊目錄及新 stage，失敗不重試。僅準備驗收，非真實 job launch 或完整 containment；live CLI 仍拒絕，authenticated creation/dispatch、controller ownership/launch intent、cleanup 待完成，不派送/認領/刪除。

## CI #44 與 Intel Mac Native Preparation 實機通過（2026-12-02）
CI #44 https://github.com/jason22432150/ci-fleet-spec/actions/runs/46694296136 三平台 success，實際 logs 確認 terminal/SDK/idle/recovery/modules，適用平台 handoff/supervisor/journal 與 Darwin command contract 通過。操作者於 a2b5403ec897245f7524ba8ece97224b149aabc0 編譯，使用 uid502 cifleet 新建 /Users/cifleet/p00-job-stage.xodd2rVI，回報 {"archive_verified":true,"live_jit":false,"prepared":true}。第一次 /usr/bin/test 不存在且在建立 stage 前停止，改用 Bash builtin 後成功。固定 x64 archive 驗證、解壓、版本/digest 與準備證據保存實機通過（操作者回報）；保留新舊 stage，不重測。這不是 live launch 或完整程序樹隔離證據，尚無派送/認領/JIT/遠端清理；接續離線 authenticated ownership/launch、cleanup gate，ARM64 延後。

## CI #45 與 authenticated creation 離線整合（2026-12-02）
CI #45 三平台 actual logs success，terminal/SDK/idle/recovery/modules 及適用 Unix supervisor/handoff/journal、Darwin contract 通過。新增 Unix journaled creation 內部 adapter：明確空清單、SDK 認證 exchange 後精確 URL/bearer/body、一次 POST、先保存收到的 set ID，再 GET 確認完整零統計與身分，scope 再確認才持久化 set_api_verified；舊 caller ID 路徑不能推進此 reservation。合成測試包含不明建立結果、ID 錯誤、busy、缺計數、scope/持久化失敗與 replay。CI 待驗證；未接 live CLI 或實際 scope verifier、dispatch、JIT、acquire、cleanup。嚴格 wire subset 待真實驗證。不重測 Intel preparation、不改舊 stage。

## CI #46 驗收與 dispatch receipt 合約（2026-12-02）
CI #46 三平台 success，macOS/Ubuntu 實際 logs 各 14 個 TestJournaledSetCreation 通過；Windows portable regression；三平台 terminal/SDK/idle/recovery/modules 通過。新增 Unix internal-only dispatch adapter，依 REST 2026-03-10，API verified set、分離 read/write token、持久 dispatch_intent、preflight callback、固定 nonce POST、拒絕 redirect/retry、200 exact run ID/URLs、先持久 dispatch_received 再驗證 run provenance、reserved + dispatch_api_verified。17 個合成案例待 CI。實際 preflight/Actions write token 尚未接入，mutable main 有競態，run SHA 不符不得認領；未授權 live dispatch/JIT/cleanup，不擴權、不重測 Intel preparation。

## CI #47 與 GET-only authenticated preflight（2026-12-02）
CI #47 三平台 success，macOS/Ubuntu 實際 logs 各 17 dispatch、14 creation 通過；Windows portable regression；SDK/terminal/idle/recovery/modules 通過。新增兩種 token 各自 scope/metadata、固定 sandbox ID、main exact SHA 前後確認、active workflow path/ID 一致及 immutable contents 的 GET-only preflight；internal scoped creation/dispatch wrapper 綁定實際 REST reader，不開放 CLI。17 個 HTTP fixture cases 待 CI。Token 權限仍須發行時驗證，Actions-write 未發行/擴權，main 競態仍須實際 Run SHA gate；不執行真實 sandbox API mutation、不重測 Intel preparation。

## CI #48 與最小權限 dispatch token 合約（2026-12-02）
CI #48 三平台 actual logs 各17 preflight cases 通過；Unix 各17 dispatch、14 creation，三平台 SDK/terminal/idle/recovery/modules 通過。新增 internal job-dispatch token 發行合約，明確批准、僅固定 sandbox Actions write + 必要 Metadata read，拒絕 installed read-only、額外權限、錯誤期限/scope、無 consumer、secret 錯誤外洩；POST 不保留 replay body。16 個合成 HTTP case 及 approval guard 待 CI。現有 App Actions read 未變更，未真實發行 token、未擴權、未接 live CLI/dispatch。後續 token 生命週期/ownership、JIT launch/cleanup 與 live wire 待驗，不重測 Intel preparation。

## CI #49 與 job JIT ownership（2026-12-02）
CI #49 三平台 actual logs 各16 dispatch-token cases + approval guard、17 preflight 通過，Unix 各17 dispatch/14 creation，SDK/terminal/idle/recovery/modules 通過。新增 internal Unix journal-bound JIT adapter：API-confirmed set/dispatch + transport-confirmed acquire、持久 jit_intent、scope/run 再查、strict one acquired/no runner set、name absent、一次 SDK JIT POST、持久 nonsecret runner ID、GET 身分及 scope/run、jit_verified。憑證僅記憶體，bounded printable、digest 僅記憶體；API-backed ACK 在 durable launch gate 前拒絕。15 個合成 SDK case 待 CI。未真實 JIT/launch/dispatch/token/cleanup/擴權；真實統計 timing/wire、credential consumer、native launch、cleanup 未驗證，不重測 Intel preparation。

## CI #50 與 durable launch handoff（2026-12-02）
CI #50 三平台實際 logs success，Unix 各15 JIT、17 dispatch、14 creation/handoff 通過，portable token/preflight/terminal/SDK/modules 通過。新增 Unix internal launch gate：exact issued credential instance 綁定 journal/probe/acquisition gate、一次消費、先持久 launch_intent、匿名 pipe bounded LF/EOF、完整讀寫才記 handoff_delivered，失敗 quarantine、不 replay/reopen。14 個 synthetic case 待 CI；trusted callback 必須自行返回，I/O deadline 非任意 callback timeout。交付不是實際 process start/readiness，API ACK 仍拒絕。未接 live launcher/CLI，未真實 JIT/dispatch/acquire/token/cleanup/擴權；stage/process evidence、scope/token orchestration、dispatch 前 session bootstrap、cleanup 待完成。Go 不保證記憶體清除，不重測 Intel preparation。

## CI #51 與 dispatch 前 session ownership（2026-12-02）
CI #51 三平台 actual logs success，Unix 各14 launch handoff、15 JIT；portable token/preflight/SDK/terminal/modules 通過。CI #50 三份 logs 已再核對。修正實際建立 set 後先 session_intent -> session_ready 才 dispatch，strict empty set/label/完整零計數與 session identity、scope 再查，不 replay。SDK session/gate 僅記憶體，verified dispatch 持久化才解除 poll gate，acquisition 要 exact session/gate；舊 isolated fixtures 分離。13 synthetic SDK cases 待 CI（包含整合 dispatch/acquire）。未真實 session/dispatch/acquire/JIT/launch/cleanup/token/擴權，不開 live CLI；實際 session lifetime/queue timing、native stage/process、cleanup 待驗。不重測 Intel preparation。

## CI #52 與 native supervisor bound process evidence（2026-12-02）
CI #52 三平台 actual logs success，Unix 各13 pre-dispatch session、15 JIT、14 handoff；portable SDK/terminal/modules 通過。新增固定非機密 NativeJobBinding（sandbox/set/run/request/runner/label/commit/stage/listener digest），supervisor PID/group-leader intent、direct child PID start、natural exit evidence。Darwin internal launch 必須符合 binding，先持久 intent，再啟動，start evidence 寫入失敗仍自然 Wait、不覆蓋、不 signal。19 portable binding case、4 Darwin synthetic child case 待 CI。僅結構證據，不代表已驗證檔案來源、runner readiness、PID lifetime/descendant containment 或 cleanup；controller stage binding/launcher/evidence reader 未接，API ACK 仍拒絕。無 live CLI、未真實 JIT/dispatch/acquire/token/cleanup/擴權；不重測 Intel preparation。

## CI #53 與 Controller stage / process observations（2026-12-02）
CI #53 三平台 actual logs 各19 binding cases、Darwin 4 synthetic child、Unix 各13 session/15 JIT/14 handoff 通過；SDK/terminal/modules 通過。新增 internal Unix stage binding：固定 job identity、canonical stage、獨立提供的 listener digest、UID/mode/fresh preparation、記憶體 directory identity；固定 bounded JSON、拒 symlink/hardlink、讀前後驗證；正式 creation path handoff 前必須 fresh binding。Start/exit observation 對照未來 trusted launcher 提供的 supervisor PID、child PID 與 journal；非零退出可記錄，不代表成功；ACK 仍拒絕。16 個 synthetic case 待 CI（nonroot fixture）。不代表可防 runner UID 偽造、完整 ancestor descriptor traversal、重新 hash listener 或 PID lifetime/containment；實際 launcher 必須獨立建立 digest/UID/PID 並保護證據。未接 live CLI/launch/session/dispatch/acquire/JIT/token/cleanup/擴權；不重測 Intel prep。

## CI #54 與 staged Listener integrity（2026-12-02）
CI #54 三平台 success；實際 macOS/Ubuntu logs 各16 stage cases 全過且無 skip，19 binding、13 session、15 JIT、14 handoff；Darwin 4 synthetic child；Windows 19 portable binding；modules 三平台通過。新增 Controller 實際 Runner.Listener SHA256 檢查，binding/handoff 前比對獨立提供的 expected digest，固定 runner/bin/Listener inode 身分，檢查 UID/mode/單一 hardlink、bounded size、nofollow/nonblock 與前後 metadata。新增9個 synthetic cases（合計25）待 CI，不執行 fixture。仍未建立 digest 來源信任、descriptor-relative ancestor traversal、launch-time TOCTOU 防護、解壓後整包 integrity、runner UID evidence isolation；ACK 保持關閉。未開 live CLI、未真實 session/dispatch/acquire/JIT/launch/token/cleanup/擴權，不重測 Intel preparation。

## CI #55 與 pinned archive Listener provenance（2026-12-02）
CI #55 三平台 success；macOS/Ubuntu 原始 logs 各25 stage case 無 skip、19 binding、13 session、15 JIT、14 handoff；Darwin 4 synthetic child、Windows 19 portable binding、三平台 modules 通過。新增單次串流 bounded gzip/tar，固定 macOS x64 Runner 2.338.2 archive SHA256/size，唯一 regular executable Listener，拒 aliases/links/duplicate，驗 gzip trailer/EOF；不解壓、不執行。Controller stage adapter 改接 archive reader、持久 NativeArchiveVerified，正式 handoff 必須具有 proof。16 portable archive cases、2 新 Unix stage cases（共27）待 CI；private commit boundary 用 synthetic proof fixture。真實官方 archive layout/parser 尚未實機驗證；reader 必須有限且可信本機來源，解壓整包完整性、launch TOCTOU、runner UID evidence isolation 仍未完成。未開 live CLI、未真實 session/dispatch/acquire/JIT/launch/token/cleanup/擴權，不重測 Intel preparation。

## CI #56 與 direct supervisor report channel（2026-12-02）
CI #56 三平台原始 logs 各16 archive、Unix 各27 stage 全過無 skip、modules verified。新增固定 bounded canonical start/exit/EOF pipe report；Darwin internal supervisor 直接送 child evidence、不重讀 runner JSON，report descriptor close-on-exec；Controller exact started supervisor command、持久 report intent、自然 Wait 且退出結果一致後才記錄，不 disk fallback、不 kill/replay、不開 ACK。14 portable protocol + 5 Unix synthetic subprocess cases 待 CI，Darwin child case 擴充。仍需 trusted launcher 建立 command/pipe/UID isolation，同 UID tampering、live streaming start/ACK、descendant containment、cleanup 未完成；取消只關 pipe，Wait 可超過 context。無 live CLI、未真實 Runner/JIT/dispatch/acquire/token/cleanup/擴權；不重測 Intel prep。

## CI #57 verified; streaming start evidence (2026-12-02)
CI #57 https://github.com/jason22432150/ci-fleet-spec/actions/runs/46791704293 success: three platforms each 14 report cases, Unix each five subprocess cases, Darwin four child cases, no skips in these cases, all modules verified. Stream first validated start frame into durable native_report_started before reading exit; retain partial evidence on missing/mismatched exit. Four new portable pipe cases pending CI. ACK remains denied; no live CLI, Runner, token, dispatch, acquisition, cleanup or permissions changed. Trusted launcher/UID isolation and official archive layout still unverified.

## CI #58 與 owned supervisor launcher（2026-12-02）
CI #57/#58 六份原始 logs success；#58 各14 report + 4 streaming、Unix 各5 subprocess、modules verified。新增 internal launcher：durable launch_intent 後建立 input/report pipe、exact trusted supplied cmd / Setsid、bounded frame、memory-only handle；collector 僅接受原 handle 一次、early failure 自然 reap，不接任意 PID/cmd/pipe。11 Unix 合成端到端案例（新增6）待 CI；固定 test executable、synthetic archive proof/credential。未接 production command factory、UID transition、executable provenance/live CLI；未真實 Runner/dispatch/acquire/JIT/token/cleanup/擴權，ACK 關閉。same UID isolation、package integrity、token orchestration、event ACK、cleanup 待完成，不重測 Intel prep。

## CI #59 與 fixed supervisor command planning（2026-12-02）
CI #59 三平台原始 logs success，Unix 各11 launcher/report 無 skip、modules verified。新增 offline fixed command plan：預定 root-owned /Library/Application Support/CI-Fleet/p00/p00-job-supervisor（未安裝），固定 -supervise-native stage/nonsecret binding、minimal env、cifleet target UID/GID/stage match；bounded binary hash、owner/mode/single link、root-owned nonwritable ancestors。13 plan + 9 binary cases + ancestor guard 待 CI。未提供 Start/UID transition/live CLI/deployment。現有 Darwin supervisor 還要求 runner-owned in-stage exe，必須改造後才能接這個 plan；Runner UID 不等於可信 Supervisor UID。未驗證 independent build manifest/pin、UID separation、ACL、executable/ancestor TOCTOU/descriptor handoff。未真實 Runner/session/dispatch/acquire/JIT/token/cleanup/擴權，ACK 關閉，不重測 Intel prep。後續優先 token orchestration 與垂直整合，避免無止境增加分離驗證。

## CI #60 與 bounded token orchestration（2026-12-02）
CI #60 三平台原始 logs success，Unix 各13 plan、9 binary、ancestor guard、11 launcher/report 無 skip。新增 internal expiry-aware App lease（固定 P00 App 6003992、三 roles）、distinct nested synchronous bundle、最早到期安全 margin、10min admission budget；先持久 token exchange intent，bundle verified 後才 create/session/dispatch/acquire/JIT，失敗不 replay/cleanup，late issuer error burn JIT。12 bundle + 9 synthetic vertical cases 待 CI。未呼叫 real issuer/API、未開 live CLI/launch/ACK、未真實 token/擴權/刪除/安裝。非記憶體安全清除或撤銷/refresh；SDK session credential lifetime、real wire、production supervisor identity、整包 integrity/TOCTOU、cleanup 待驗；不重測 Intel prep。

## CI #61 與 synthetic native event receipts（2026-12-02）
CI #61 三平台原始 logs success，Unix 各12 token bundle、9 orchestration 無 skip、modules verified。新增獨立 event pending/cursor、exact owned supervisor/session/event state gate、durable ACK intent/confirmed receipt，不覆蓋 native report phase 或 admission ID。七個 synthetic vertical cases 接續 SDK admission fixture、synthetic archive proof、實際本機 test supervisor/credential/report pipes、isolated mock event ACK；拒 early ACK/ambiguous DELETE/receipt failure/intent failure/copied handle/unknown event。既有 live API checkpoint 保持拒絕、不 attach real SDK event session、未真實 ACK/remote mutation/cleanup。測試先 complete report 再 ACK，尚非實際 concurrent queue sequencing。production supervisor UID isolation、REST terminal integration、actual archive/wire/timing、cleanup 待驗；不重測 Intel prep。待 CI。

## CI #62 與 native terminal receipt / cleanup review（2026-12-02）
CI #62 三平台原始 logs success，Unix 各16 orchestration（含7 vertical）無 skip，modules verified。新增 exact supervisor natural exit + event ACK receipt + acquisition/session/job binding 後的 REST terminal receipt，僅存 numeric REST job ID（不同於 SDK request ID）、allowlisted conclusion、observed time。重用 ReviewCleanup 作 offline review：repo/set/runner/session owner match、explicit idle/offline、terminal/runner freshness；busy/online retain、不明 quarantine。新增5 vertical（共21）、正常及失敗 job 各9 review decisions 待 CI。全部 synthetic observations；實際 remote ownership/inventory adapter、descendant containment、production UID isolation、live concurrent ACK 未驗證。ReviewCandidate 只供人工審查，不授權 deletion；未開 live API、未刪除或擴權，不重測 Intel prep。

## CI #63 與 isolated supervisor / synthetic UID probe（2026-12-02）
CI #63 三平台原始 logs success，Unix 各21 orchestration（12 vertical）無 skip、modules verified。新增 shared fixed root-owned supervisor/evidence paths、Darwin internal isolated adapter：root supervisor、explicit cifleet UID/GID/primary group credential、clean env、bounded Listener hash、exclusive root-private evidence（不寫 runner stage），Controller supervisor cwd 改 /。live native mode 仍未接 CLI。新增固定 credential-free -verify-native-isolation，未來經使用者批准於 Intel Mac 驗證實際 child UID/GID、無 wheel/admin groups、root sentinel read/write-open denied（不寫入、不使用 JIT/network）。11 command + 7 Listener + 1 host guard 待 CI。hosted 只測 contract/fixture，不代表已實際降權；未安裝或建立 evidence parent，需另行批准實機驗收。ACL、ancestor/launch TOCTOU、whole-package integrity、descendant containment、root broker authorization 待驗，無真實 Runner/session/dispatch/acquire/JIT/token/ACK/cleanup/擴權，不重測既有 Intel prep。

## CI #64 與 Intel UID Isolation 實機通過（2026-12-02）
CI #64 三平台原始 logs success；macOS 11 isolated command + 7 Listener + host guard 無 skip。使用者提供 Intel Mac 實機輸出：固定 commit 78a60262877cbeb844af74a5b99bb7ba49ef5583，Mach-O x86_64，編譯及安裝 SHA256 94a1da78bc4c70073d8f7a32521b02fed40980e585a9e68e6d55fa69d5271c02 一致。CI-Fleet/p00 root:admin 0755、evidence root:admin 0700、p00-job-supervisor root:wheel 0755。-verify-native-isolation 四項 true（runner_identity/no_privileged_groups/evidence_read_denied/evidence_write_denied）。此為使用者提供的實機驗收，非遠端獨立存取；不重裝、不重測此版本，保留證據。雜湊僅適用此次實機編譯，不是通用 release pin。未啟動官方 Runner、未真實 JIT/token/dispatch/ACK/cleanup。下一步 offline operator-authorized launch boundary 與 concurrent session events；未確認 broker authorization、完整 ACL/TOCTOU/package integrity、descendant containment、real API/cleanup 前不開 live mode。

## CI #65 與 concurrent synthetic SDK event lifecycle（2026-12-02）
CI #65 原始 logs 三平台 success，Unix 各21 orchestration（12 vertical）無 skip，macOS 11 isolated command。新增 concurrent coordinator：durable start 後通知、SDK GetMessage/DeleteMessage、child 活著時 ACK intent/receipt、自然 Wait 後 terminal。單一 event consumer，report failure cancel request、event failure close report pipe 並自然等待，不 signal/kill。6 新 vertical（共27）使用 test-only in-memory attached transport，child 等 final ACK release，涵蓋 invalid start/ambiguous ACK/unknown event/missing exit/receipt failure。待 CI。未開 production attachment/CLI 或真實 token/Runner/dispatch/ACK/cleanup，不修改已驗收 Intel 安裝。operator-authorized root launch、real long poll/empty queue/refresh、descendant containment、整包 integrity、ACL/TOCTOU、cleanup 待驗；自然 Wait 可超過 context。

## CI #66 與 single-use operator launch approval（2026-12-02）
CI #66 三平台原始 logs success，Unix 各27 orchestration（6 concurrent）無 skip、modules verified。P00 選 operator-invoked root boundary，不新增常駐 privileged broker/sudoers。新增 exact nonsecret approval schema（完整 Job Binding、Supervisor SHA、UID/GID、最多5min）；internal isolated Darwin supervisor 必須讀 protected canonical 0600 single-link approval、rehash installed binary、exclusive synced root-private stage reservation + consumed receipt 後才可 Start，不 replay。16 portable + 11 Darwin file/reservation cases 待 CI。未開 live CLI/approval creation、未實際授權或安裝變更、未真實 JIT/session/dispatch/ACK/cleanup/擴權。已驗收 Intel install 仍 78a6026，未包含新 gate；未來 live launch 前須另行批准版本更新。後續準備最小 P00 readiness runbook/controlled command/approval creation 並加入 pre-admission approval（本輪只管 post-admission launch）；ACL/TOCTOU/整包 integrity/descendant containment/real queue timing/refresh/cleanup 未證明，不重測未變更的 Intel install。

## CI #67 與 prepared-stage pre-admission permit（2026-12-02）
CI #67 三平台原始 logs success，各16 approval、macOS 11 reservation，無 skip、modules verified。新增 exact pre-admission approval（fixed repo/label/commit/stage、Listener/Supervisor SHA、UID/GID、<=10min）、root Intel read-only host adapter 及 durable journal-bound permit；實際 adapter 驗 installed binary/pinned archive/stage，但無 operator CLI 建立 permit。orchestration 改 exact permit、expiry deadline、token 前/首次 mutation 前/JIT 後重驗 stage、回傳 JIT 前 bind 原 inode；合成 fixture 替代 host/archive proof。13 portable +5 新 orchestration（共32）待 CI，vertical 重用預選 stage。未實際授權、token、remote mutation、Runner 或更新安裝。live CLI 未接；下一步最小 root-invoked entry、post-admission approval 與 readiness runbook。ACL/TOCTOU/整包 integrity/real queue refresh/timing/descendant containment/remote ownership/cleanup 未驗，不重測已驗收 Intel 安裝。

## CI #68 與 read-only native readiness entry（2026-12-02）
CI #68 三平台原始 logs success，各13 approval、Unix 各32 orchestration，無適用測試 skip、modules verified。新增 SDK CLI p00-native-readiness（root Intel host/account、independent installed Supervisor SHA、unused evidence slot、official pinned archive-derived Listener SHA 與原 prepared stage）。唯讀、無 extraction/launch/journal/token/API/approval/cleanup，JSON 永遠 live_launch_enabled=false，非 live readiness。7 stage +6 slot +1 guard 待 CI。下一步用既有 archive/stage 實際驗證 parser，不重測已驗收 UID isolation；現有 78a6026 install 不覆寫。全包/ACL/TOCTOU、queue refresh、descendant containment、remote ownership/cleanup 未證明。CLI 位於 poc/sdk module，參數 -stage（basename）、-supervisor-sha256（獨立紀錄）、-archive（絕對路徑）。正式入口與人工授權仍待完成。

## CI #70 與 Intel Native Readiness 實機通過（2026-12-02）
#69 binding digest regex/stage validator 問題已於 5facf9a64949ad0e93930f858799e8a83aec5a8a 修正；#70 三平台原始 logs success，Unix 各7 stage、6 slot、read-only guard 無適用 skip。使用者提供 Intel Mac 實機輸出（Go 1.27.4 darwin/amd64、cifleet UID502/GID20），/Users/cifleet/p00-job-stage.xodd2rVI 0700、/Users/cifleet/p00-runner.j6KrjCIl/archive.tar.gz 0600；host_verified、supervisor_pin_verified、evidence_slot_available、archive_verified、listener_verified 全 true，live_launch_enabled=false（正確）。Listener SHA256 80fd9a9e4d8b8c1d421199efda67dd922d787dd03245069430f88bf9c722d512；Supervisor SHA256 94a1da78bc4c70073d8f7a32521b02fed40980e585a9e68e6d55fa69d5271c02。此為實際 archive parser 與 selected Listener 比對、使用者提供證據，非獨立遠端 host 存取；不代表整包、launch-time TOCTOU、descendant containment 或真實 API 驗證。保留 stage/archive/78a6026 install/證據，不重測未變更項目。下一步收斂受控 single-job entry 與 go/no-go；Actions Write、真實 dispatch、Supervisor 更新須另行明確批准。未真實 token/Runner/API mutation/approval/cleanup，不擅自擴權或安裝。

## CI #71 與 consolidated single-job lifecycle（2026-12-02）
CI #71 三平台原始 logs success，Unix 各32 orchestration、7 readiness stage、6 slot、guard 無適用 skip。新增 internal single lifecycle：exact permit→JIT→matching short-lived launch approval→trusted command factory→attached event transport→natural Wait→REST terminal receipt；失敗 burn local JIT/quarantine、不 replay/delete。7 新 synthetic orchestration（共39）待 CI。尚無 production command/approval writer/root CLI；callback approval 不是 OS authentication，未來 child-side root approval 仍必須。新增 docs/07-P00-LIVE-GATE.md，真實 Job NO-GO、最小前置條件與順序；不重測已驗收 Intel 安裝。全包/ACL/TOCTOU、actual queue/refresh、descendant containment、remote ownership/cleanup 未驗；Actions Write、real dispatch、install upgrade 需明確批准，未執行真實 mutation。

## CI #72 驗收與 protected approval publication
三平台 raw logs success，Unix 各39 orchestration（含7 lifecycle），無適用 skip。新增 root-only journal-bound approval publication，canonical JSON、exclusive create、sync，七個 fixture 待 CI。尚未接通正式入口，不代表操作員授權或 ACL 驗收，真實 Job 仍 NO-GO。

## CI #73 與 protected command/shared wire（2026-12-02）
CI #73 三平台 raw logs success，Unix 各7 publication、39 orchestration 無適用 skip。沿用既有 publisher，新增 shared canonical args/approval wire、publication journal intent/receipt、exact root command factory/Start 前 pin 核對、Darwin internal FD0/FD3 protected invocation。16 wire +6 journal +2 guard 待 CI。未接 public live CLI 或 production lifecycle、未實際授權/啟動/安裝。實機 inherited pipe deadline（不支援即拒絕）、完整套件/ACL/TOCTOU、real queue refresh、descendant containment/cleanup 待驗。保留原 Intel 安裝，NO-GO。下一步優先完整套件/ACL 與 operator-controlled entry，不再新增獨立 approval model。

## CI #74 與 full package/ACL observation（2026-12-02）
CI #74 三平台 raw logs success，各16 wire，Unix 各6 journal/root guard，Darwin invocation guard 無適用 skip。新增 pinned manifest（regular files/directories）、完整解壓 tree 比對（內容、owner、mode、禁止 extra/link）、固定 protected path ACL observation（/bin/ls -lde 拒絕 allow/unknown）、readiness -full-package 選項；actual pre-admission adapter 在 token 前要求此驗證。11 manifest +10 tree +7 ACL parser 待 CI。保守拒絕 links/non-ASCII/extra（含可能產生的 diag），不擅自刪除或修改，實際 Intel archive layout/ACL output 待驗。原 Listener-only readiness 與安裝不變。此為觀測，非全部 Runner 檔案 ACL/effective access 或 launch-time immutable/TOCTOU proof。未真實 approval/token/remote mutation/launch/cleanup，pipe deadline/正式 operator entry/queue refresh/containment/cleanup 待驗，NO-GO。

## CI #75 與實機 ACL 通過、完整 Manifest 未通過（2026-12-02）
#75 三平台 raw logs success，各11 manifest，Unix 各10 tree/7 ACL 無適用 skip。使用者提供 exact commit 849541c888181221ff089eb4ff33d9c40129dc08 Intel Go1.27.4/UID502/GID20 實機輸出：原五項 true + protected_acl_verified=true，live_launch_enabled=false；full package manifest not verified，尚未進入 tree 比對，原因未知（原 archive pin 仍通過）。新增固定 reason + numeric entry/type/mode diagnostic、不輸出 archive path/body/raw errors，CLI 傳遞原因；6 regression cases 待 CI，另拒絕 absolute/empty directory name。未放寬 link/special entry 等限制，不刪除或修改現有套件/安裝。下一步依精確診斷及 pinned archive metadata review，僅支援可安全驗證的實際 entry type。NO-GO。

## CI #76 與 pinned symbolic link 支援（2026-12-02）
#76 三平台 raw logs success，各11 manifest/6 diagnostic，Unix 各10 tree/7 ACL 無適用 skip。使用者 Intel 實機原五項及 ACL true，manifest entry=5896 type=0x32 mode=0755，確認拒絕 tar symbolic link。新增 exact relative Linkname、manifest-only bounded resolution（禁止 escape/missing/case alias/non-directory traversal/link parent/recursive directory alias），Lstat/Readlink 核對 owner/nlink/原始 link text，不跟隨連結讀內容，實際 regular target 獨立 hash。仍拒絕 hardlink/special entry。16 link manifest +7 link tree 待 CI；實際 archive link text/layout、整包 tree 未驗，NO-GO。不修改既有 stage/archive/install、不刪除或 live mutation。

## CI #77 與實機 full manifest 通過（2026-12-02）
#77 三平台 raw logs success，各16 link manifest/11 manifest/6 diagnostics，Unix 各7 link tree/10 tree/7 ACL 無適用 skip。使用者 Intel exact commit 60cadab74f983bebdc5fa5cd47b42f1555052a16：原五項及 protected ACL true，package_manifest_entries=11547，full runner tree not verified，live_launch_enabled=false。實際 pinned manifest/link layout 已驗，不代表 extracted tree。新增 tree 固定 reason + sorted manifest index（非 tar ordinal）診斷 root/extra/missing/owner/mode/type/link/size/content/identity、evidence slot 獨立錯誤；只分類可能的 top-level _diag，不讀內容、不豁免。3 新 tree cases、原 tree/link reason assertions 待 CI。未修改實機安裝、檔案或權限，未真實 mutation，NO-GO。

## CI #78 與 _diag preparation log policy（2026-12-02）
#78 三平台 raw logs success，各11 manifest/6 diagnostic/16 link manifest，Unix 各13 tree/7 link tree/7 ACL 無適用 skip。使用者 Intel exact d3ec1e725aba2c3232686ed34dc5021e6573b621：原五項/ACL true、manifest=11547、unexpected top-level _diag、live_launch_enabled=false。核對官方 v2.338.2 HostContext.cs、HostTraceListener.cs、Runner.Listener/Program.cs，Listener 建立 _diag，Runner_yyyyMMdd-HHmmss-utc.log 格式。新增僅 top-level _diag metadata exception：0700/owner、至多16 regular nlink1 nonexec files、有效 UTC timestamp、no group/world write、總<=64MiB、無 nested/link、bounded enumeration + final snapshot；不讀內容、不證明 log origin、不刪除/改權限，其他 extra 拒絕，pinned payload 仍逐檔驗。18 新 diag fixtures 待 CI；實際 _diag metadata 及整包尚未通過，NO-GO。

## CI #79 與完整套件實機通過 / inherited FD0（2026-12-02）
#79 三平台 raw logs success，Unix 各18 diag/13 tree/7 link tree/7 ACL，各平台11 manifest/16 link manifest 無適用 skip。使用者 Intel exact 6c788b689304ed201d0f166246496345cd1cd4bf：host/supervisor pin/evidence slot/archive/Listener/protected ACL/package tree 全 true，manifest=11547，exit 0，live_launch_enabled=false；保留已驗 stage p00-job-stage.xodd2rVI 與既有安裝，不重測未變項目。這是 pinned package observation，不證明 launch-time immutability/TOCTOU/全 host ACL/log provenance。internal invocation 改為 bounded nonblocking FD0 reader（5ms wait、exact LF/EOF、deadline 後拒絕），不依賴 inherited os.Stdin.SetReadDeadline、無 background read/Job timeout；10 re-exec synthetic cases 待 CI。未開 live CLI/未真實 mutation，下一步集中 operator entry/immutable fence、版本化 Supervisor 安裝審查及 Intel pipe 驗收，Actions Write/安裝/dispatch 需明確批准。actual queue refresh/descendant containment/cleanup 未驗，NO-GO。

## CI #80 與 protected sealed payload snapshot（2026-12-02）
#80 三平台 raw logs success，macOS ARM64/Ubuntu 各10 inherited pipe re-exec、無 skip，Windows success。保留 #79 Intel full package PASS。新增 root-only internal snapshot：固定 evidence parent 下 exclusive stage.payload，先驗 pinned compressed bytes、manifest-derived dirs/files、links-last、逐檔 hash、0444/0555、sync、strict sealed tree 無 extras；不讀 mutable stage 或 root tar，不覆寫/刪除。11 fixtures + host guard 待 CI。官方 v2.338.2 Runner JIT 寫入 root config，需 writable runtime；snapshot 在 root-private evidence parent 不可直接執行，未整合 live launcher，非 TOCTOU 已解決。後續確認 runtime/immutable payload 與 effective ACL，無實機變更/remote mutation，NO-GO。


## CI #81 與 Runtime namespace（2026-12-02）
CI #81 三平台通過；Unix 11 sealed payload cases 及 host guard，另有 10 inherited FD0 cases、39 orchestration cases。固定上游 v2.338.2 Runner.cs/HostContext.cs/Program.cs/Runner.Sdk/Util/IOUtil.cs 顯示 Runner root 由 entry assembly bin parent 決定，JIT 寫 root config，且 root/ancestors 必須可列舉。現有 private sealed snapshot 不能直接作為 runtime。新增已知 root runtime 名稱 collision guard（case-insensitive、before reservation），不是 JIT key/path 全面驗證。下一步先設計無憑證、獨立 synthetic layout probe，檢驗 UID 502 無法修改、替換、rename protected payload/ancestors，runtime 可必要讀寫，其他帳號無權限；不使用 staff 共同寫入權、不放寬 evidence、不改 sudoers、不啟動正式 Job。若 root 不可寫方案不相容，另行評估 sticky/ACL 或隔離 Provider，不先開放 writable root。實機尚未進行。


## Synthetic runtime POSIX mode comparison (CI #82 verified, 2026-12-02)
新增 runtime-layout-probe.py：僅於隔離測試環境、root、Python 3.9+、明確 --synthetic-only 時使用；自行建立並回收 /tmp 下唯一合成目錄，固定 numeric UID/GID，無 GitHub 網路/憑證/Runner 或既有 stage 存取。Linux 開發容器已執行：exit 0；缺旗標 exit 2。0550 root 可寫預建 config、不可 create/delete，與官方 ephemeral cleanup 不相容；01770 sticky root + 獨立 synthetic group 可 create/delete，已測 immutable payload write/chmod/rename/delete 及祖先 rename 皆拒絕，但可新增未知 root entry。兩者 outsider listing/read/write 拒絕。這不是實機 Darwin ACL 或完整安全驗收；不要自行在 Intel Mac 執行、改 group、使用 staff 寫權限或更新 Supervisor。後續先審查 JIT/runtime 路徑、自動更新、ACL 與實際 cifleet 身分，再另行提供審核過的操作指令。Hosted Go CI 不執行此 root probe。


## Offline JIT runtime layout candidate (CI #83 verified)
ValidateNativeJITLayout is standalone and intentionally not wired into JIT or native launch. It checks a conservative proposed three-file base64 JSON schema, _work, Ephemeral and DisableUpdate, rejecting duplicate/case-folded keys and other root paths with fixed errors. The actual service schema has not been observed by this code; do not use it to reject or rewrite a real JIT yet. Upstream Runner.cs refresh handlers invoke SelfUpdater/SelfUpdaterV2, so DisableUpdate is not proof of containment. The synthetic Python layout probe was not run by CI #83 and prior local evidence needs independent reproduction. No operator command, Runner launch or permission change is requested in this step.


## CI #84 verified / reproducible synthetic runtime probe
三平台 raw logs 各19 JIT layout cases 通過。已獨立重現原 Python probe（exact Git blob 37db0e2efdb666cbeab95e9e9531b8da079f9549，Linux container、exit 0，缺旗標 exit 2）。擴充 root-owned run.sh write/delete/replace、externals rename、未知 symlink、alias write、版本更新目錄建立、最終 payload type/owner/mode/nlink/content 複核；新 blob 7a33bd6ca21b49a7fff37959f3a0f7525ea4630e 本地兩種 mode 通過。0550 alias 不存在而未嘗試寫入；01770 可新增 symlink/update directory 但已測 protected payload 不可寫/替換。既有 Ubuntu Hosted CI main push 加入 synthetic-only probe，不增加 workflow。不可將這個 Linux 測試當作 Darwin ACL 或更新安全證據；目前不要求使用者在 Intel 執行。


## CI #85 verified / hosted Darwin ACL candidate
Ubuntu hosted logs independently verify both synthetic modes and missing-flag guard; sticky mode allows arbitrary root entries. New runtime-acl-probe-darwin.py runs only on the existing macos-15 hosted main-push CI as root with explicit synthetic flag. It compares named-user ACL on a fresh root-owned 0700 directory, per-file config delete ACE and optional add_file. Uses existing daemon/_www identities with dropped process privileges; no directory service changes, real cifleet account or secret. Baseline protection and config lifecycle/unknown-entry observations are separate; green CI is not a launch permit. Do not run on the operator Mac yet. Hosted Darwin results pending; actual JIT schema, update containment and Intel effective ACL still open.


## CI #86 failure / Darwin diagnostic retry
macOS 15 probe exited 1 before emitting results; Ubuntu/Windows succeeded. Exact failure cause unconfirmed. Fixed diagnostic phases and numeric errno/returncode plus limited stderr classification added, no raw exception/stderr or permission-policy changes. Do not request Intel execution until hosted diagnostic results are reviewed. NO-GO.


## CI #87 / synthetic Darwin group-policy compatibility
actor_child exited 2 before policy results; exact UID/GID vs group branch unknown. Modern Darwin getgroups can return directory-service membership independently of setgroups. Only the disposable daemon/_www fixture may include named everyone/localaccounts in addition to pinned primary GID 1/70; root and unknown groups are denied. Distinct fixed diagnostics and bounded numeric unexpected group IDs added. No live identity policy changes or Intel operation. Hosted CI pending.


## CI #88 / hosted ambient group mapping
Darwin child rejected observed GIDs 100 and 701. Require exact expected name/ID pairs for everyone, localaccounts, _lpoperator and com.apple.sharepoint.group.1, only for hosted synthetic service identities; unknown/root groups denied and no group permissions granted. The expected mapping must be verified by the hosted runner. Outsider checks precede actor config deletion. No actual ACL results yet, no Intel operation or production permission change. NO-GO.


## CI #89 / one-shot precreated config candidate
Hosted Darwin baseline probes passed; strict precreated config is writable/deletable without root creation, while add_file permits arbitrary file/symlink and newly created config cannot be deleted. Added third one_shot fixture with the three proposed JIT filenames, per-file delete ACE, no root create/delete_child, per-file write/read/delete and denied recreation, outsider checks, diag/work writes, exact root entries and root-observed absence. CI pending. Not actual service-issued config, runner, self-update containment or physical UID502 acceptance. Do not run on operator Mac yet.


## One-shot hosted verification / update boundary observation
Run 46924666589 at 24c1ff0 passed all platforms; raw Darwin logs confirm three synthetic placeholders are writable/readable/deletable and cannot be recreated, exact root entries and payload integrity. Fixed upstream v2.338.2 ConfigurationStore Save* deletes/recreates settings/credentials; SelfUpdater/V2 stages in _work/_update before root versioned directories and work script execution. Added only synthetic staging/marker execution and root versioned/migrated/flag denial checks. A positive work execution result demonstrates a limitation; do not interpret as update containment. Hosted CI pending; no actual runner or Intel operation.


## Update boundary marker correction
Run 46926821320 failed only the new work-script observation on Darwin; previous ACL and root/staging observations passed. Local Linux shell reproduction established a double-escaped newline bug (old marker gains trailing n). Use chr(10), fixed diagnostic statuses and exact output comparison; no permission relaxation or claim of Darwin execution until CI. NO-GO.


## Update boundary verified / direct exit disposition
Run 46928397266 passed all platforms; Darwin work script status matched and root update creation denied, staging writable. Native Listener already executes directly (no run.sh loop). Added fixed pinned-version exit classifications and exclusive bound native-exit-disposition.json local observation, no wire change or automatic restart/cleanup. Tests pending hosted CI; not a job receipt or process containment proof. No Intel operation requested.


## Exit disposition verified / process-group limitation probe
Run 46929442770 passed all three platforms, nine exit cases per platform and five Darwin bound-child cases. New Unix synthetic reexec test demonstrates direct parent exit and group-query limits with ordinary and separate-session descendants, release EOF and a fixed fixture deadline. Signal 0 is observation only; no production PID scan, kill, restart or cleanup. CI pending. No physical host action or live entry.


## Process group verified / native cleanup review quarantine
Run 46930361432 passed both Unix descendant cases on macOS/Linux and all three platform jobs. The native SDK review gate now withholds offline ReviewCandidate while containment is unproven, preserving active Retain. Generic review and terminal receipt unchanged. No caller boolean, signal, cleanup or production boundary added; policy/vertical tests pending CI. No Intel operation.


## Native cleanup verified / test-only UID snapshot
Run 46931342589 passed all platforms, five native cleanup cases and two vertical terminal cases per Unix platform. Added bounded numeric ps observation and twelve parser cases, including Darwin kernel PID 0; group/session fixtures check their own known descendant PID against real/effective UID snapshot. No argv, environment, raw output, arbitrary PID signaling or live use. Positive observation is diagnostic only; absence is not containment and cannot lift quarantine. Hosted CI pending; no operator-host operation.


## UID snapshot verified / internal diagnostic summary
Run 46932382870 passed all platforms; Unix parser and descendant checks passed. Extracted internal diagnostic-only UID observation with bounded numeric parsing and aggregate counts, no process identifiers returned by the summary. Zero matches is not containment. No CLI, production scan, signal or cleanup integration. New CI pending.


## UID diagnostic verified / fixed dedicated UID observation entry
Run 46932993164 passed all platforms; Unix parser, summary and descendant checks passed. Added fixed credential-free Supervisor -observe-native-uid mode guarded by existing Darwin amd64 root installed-executable and exact evidence-root checks, dedicated cifleet identity lookup before/after aggregate count-only observation, schema validation. No arbitrary UID/PID/command/path, write, JIT, signal or cleanup. Tests pending hosted CI; installed host binary unchanged. Do not run on operator Mac until separately reviewed and approved. Zero count is not containment.


## Dedicated UID CLI verified / private runtime candidate
Run 46933485598 passed all three platforms. Added fixed Darwin amd64 root-only private runtime preparation from pinned archive bytes, exclusive <stage>.runtime, three empty config files and two empty runtime directories, exact payload and placeholder checks. No ACL grant or runnable exposure; no actual credentials, operator installation or cleanup. Synthetic Unix tests pending. Distinct runner identity and effective access remain unverified on the physical host.


## Private runtime candidate verified / distinct UID hosted probe
Run 46933979332 passed all platforms; nine Unix runtime candidate cases and sealed regressions passed. Added explicit hosted macOS arm64 root test of actual Go candidate materialization with synthetic pinned archive, root-owned private ancestor and distinct daemon/_www identities. Positive account/read/write controls precede private access denial and full tree recheck. Main-push only, fixed temporary fixtures, no actual Runner, cifleet account, ACL grant or deployment. CI pending; no physical host operation.


## Hosted fixture workflow repair
Commit 1166951 had a failed Actions check suite with zero jobs due to a malformed workflow insertion. Reconstructed the workflow using literal insertion; local YAML parsing, matrix/step checks and bash syntax checks passed and blob hash matched. Actual hosted fixture not yet executed; no permission or test policy change.


## Distinct UID access verified / Go fixture ACL phase
Run 46934865649 passed all platforms and the explicitly executed hosted root distinct-UID probe. Extended only that fresh synthetic fixture with named actor ACLs, ancestor listing, fixed inert executable, config/work write-read and cleanup, outsider denial and protected namespace denial; verify full tree before one-shot config deletion and consumed payload afterward. No production ACL grant, real credentials or Runner invocation. Hosted CI pending.


## Go ACL fixture verified / bounded ACL helper
Run 47004100428 passed all platforms and all five root fixture access subtests. Extracted internal Darwin ACL helper with exact named ACE check, fixed fresh single-slot fixture parent, initial payload verification and parent-last grant; rejects replay and shared evidence path. Still restricted to disposable daemon fixture, no production ACL or live Runner. New parser and integration tests pending CI.


## ACL module verified / separate private namespace
Run 47007277197 passed all platforms, sixteen parser cases and five root fixture cases. New fixed operator-provisioned sibling runtime root separates private stage reservations from evidence. Credential-free preparation only, exclusive 0700 slot/job-runner, exact archive/candidate verification, no ACL grant, no operator installation. Seven synthetic reservation cases and Darwin host guard pending CI. Real publication remains disabled.


## Runtime namespace verified / scoped synthetic ACL integration
Run 47009203772 passed all platforms, seven Unix reservation cases and existing root ACL fixture. Hosted root fixture now creates two private stage slots through the actual namespace reservation helper and separate synthetic evidence. Only one slot is published with named ACL; test both identities against the still-private sibling and evidence, verify all unrelated ACLs and contents afterward. No production publication or live CLI. Same UID cannot be assumed isolated from another already-published slot. New CI pending.


## Scoped ACL verified / one-shot publication reservation
Run 47011059519 passed all platforms and scoped private sibling/evidence checks. Added exclusive global P00 publication slot in private evidence with synced fixed identity record, consumed before any hosted fixture ACL grant. No release, including partial failure or consumed config; concurrent and replay tests plus hosted sibling denial pending CI. No production grant/CLI or actual host changes. Independent containment and operator recovery remain open.


## One-shot publication verified / internal JIT validation integration
Run 47012167538 passed all platforms and concurrent/single-publication checks. Internal native invocation now validates the candidate JIT layout after inherited FD0 read, both command builders reject out-of-policy input, legacy adapter rejects before intent. Eight additional inherited pipe cases and Darwin construction regressions use fixed synthetic values. No live CLI or actual JIT; schema and protected runtime launch remain unverified. New CI pending.


## Internal JIT verified / published runtime prelaunch observation
Run 47013367238 passed all platforms and new JIT handoff cases. Added read-only published runtime verification with fixed Intel root namespace, independently pinned archive, exact publication record and ACL/full tree checks. Existing hosted fixture checks fresh/other/consumed slots, Unix reservation verification cases pending CI. No real publication, launch wire change or actual Runner. Full archive ACL cost and containment remain open.


## Published runtime verification passed / ACL batch inspection
Run 47015331550 passed all platforms and the hosted published runtime observation. Empty-ACL manifest checks now use bounded 64-path batches, exact path coverage and reject any ACE; individual named ACL checks and full tree verification remain unchanged. Added parser and actual multi-batch filesystem tests. New CI pending; full official package timing not measured. No live launch or deployment.


## ACL batching verified / production-shaped publication adapter
Run 47016316654 passed all platforms and 138-nonlink macOS batch test. Added fixed Intel root library publication adapter requiring independently verified operator approval and installed digest, exact protected approval file, sole real stage, pinned archive and no observed dedicated UID process. Shared mutation seam checks guards before reservation and exposure and verifies published tree; hosted wrapper remains fixture-only. Not exposed by CLI, never invoked on real host, zero snapshot is not containment. New CI pending.


## Protected launch wire (closed live gate)
Run 47018659476 passed all platforms and publication guard tests. Canonical launch wire and isolated command builder now select the protected runtime stage; legacy stage is preparation evidence only. Both old internal mutable-tree launch adapters and SDK installed-root Start gate deny live execution. Synthetic tests and credential-free preparation remain. Controller/supervisor versions must match. This is a command-contract migration, not a live launch implementation. New CI pending.


## Protected launch contract verified / fixed host inspection
Run 47020719833 passed three platforms and canonical protected-path/legacy-denial tests. Added fixed installed-supervisor read-only -inspect-native-runtime diagnostic; no write, ACL mutation or launch. New CI pending, actual host not inspected. See docs/08-P00-NATIVE-BOUNDARY.md for the unresolved trusted-Native vs independent containment decision; no gate relaxation.


## Separate read-only diagnostic v1
Run 47021901819 passed all platforms and host observation tests. New cmd/p00-runtime-inspect uses a separate fixed root-only versioned path, no args, no Runner execution, and shares only read-only host observation. See docs/09-P00-DIAGNOSTIC-INSTALL.md for the proposed nonreplacement native build/install review. New CI pending; no actual install or host operation.


## Intel diagnostic verified / separate pinned runtime probe
Operator-reported actual diagnostic exit0 after explicit approved independent installation; existing ancestor/evidence/supervisor ACL true, identity true, publication absent, runtime absent, zero UID snapshot, live false. Added fixed root-only standalone runtime-probe command in diagnostics-v2 for isolated runtime-probe-v1, pinned stdin archive, local fixture ACL, actual nonroot access and --version checks, post-version tree with bounded metadata-only diag exception. New CI pending; no actual probe execution or installation. Separate approval required; no live launch.


## Intel runtime probe stopped before publication (2026-12-03)
Run 47041445525 at 46296a635588d43301d3e20b08cb463d7f5c4719: macOS 15 ARM64 144030497917, Ubuntu 144030497680, Windows 144030498103 success, host guard/hosted fixture and module verification observed in raw logs. Operator reported clean native Go1.27.4 darwin/amd64 CGO=1 build and separately approved diagnostics-v2 installation, matching binary SHA256 41fde333bc326aa8871a6ec29ef88edb702f96f1ef56b8136705784c86ac241d. Actual probe exit1 at fixture_acl, archive verified, manifest 11547, Listener SHA pin matched, private_runtime_verified=true; fixture_acl/effective_access/version/post_version/UID-after all false, live false. Read-only follow-up: root-owned base/namespace 0755, evidence/stage/root 0700, three empty cifleet:staff 0600 config placeholders, work/diag 0700, sampled payload sealed; no publication slot or named ACL on inspected entries. UID502/GID20 matched eight processes at follow-up. This is not proof of the earlier failure cause; pre-reservation tree/ACL scan and guard remain candidates. Retain fixture and installed diagnostic; no rerun, ACL repair, termination, cleanup or gate relaxation. New fixed ACL failure phases and guard reason fields distinguish pre-reservation/ACL/identity/UID refusal without raw subprocess output. Hosted synthetic denied-guard test verifies no reservation/ACL change before normal positive path; CI pending. No new install or actual Runner execution. NO-GO.


## Retained runtime review
CI #116 passed all platforms and raw guard-denial evidence. Extracted shared read-only private preflight and added independent fixed Intel diagnostics-v3/p00-runtime-review for the retained v1 fixture, pinned archive stdin and aggregate UID counts. No mutation, no launch or repair. Hosted preflight/collision and command/host checks pending CI. Existing fixture and diagnostic binaries retained; separate install approval required.


## Intel retained runtime review verified (2026-12-03)
CI #117 run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47075369745 at ccb9665ca6d5063dd1810381f75b354e45805f85: Ubuntu 144145090082, Windows 144145090550, macOS 15 ARM64 144145090563 all success. Raw logs confirm TestRuntimeReviewRejectArguments, TestRetainedRuntimeReviewHostGuard, retained_private_preflight_verified=true/reservation_created=false/acl_changed=false, publication_guard_denial_verified=true, hosted positive ACL fixture; no Go FAIL/SKIP and modules verified. Operator reported clean native Go1.27.4 darwin/amd64 CGO=1 build and explicitly approved separate diagnostics-v3 installation, root:wheel0700 directory/executable, executable size 7720064 bytes, matching SHA256 02d46695d611bcaee78ad01ec825ea43ffa69ae7510559ae1af415a0ce669fe7. Actual read-only review exit0 phase=complete, identity_verified=true, UID snapshot matching/real/effective=8/8/8 snapshot_only=true, production namespace and publication absent verified, fixture reservation absent verified, archive verified, 11547 manifest entries, listener SHA256 80fd9a9e4d8b8c1d421199efda67dd922d787dd03245069430f88bf9c722d512, private_preflight_verified=true, live_launch_enabled=false. Retained runtime-probe-v1 is currently verified private; no new publication or Runner invocation. Nonzero UID count is a confirmed current negative publication guard, not proof of the original historical failure; cannot assume these are Runner processes or that they are safe to terminate. Next collect read-only process identities (PID/PPID/real/effective UID, executable basename only; no args, environment, credentials, command output beyond required fields), review ownership and ordinary session/service status with operator. No signals, logout, account changes, ACL repair, reuse/removal of fixture, new install or live launch authorized by this result. Snapshot is not containment. Preserve original Supervisor and diagnostics v1-v3. Actual --version, post-version verification, independent containment/trusted Native boundary decision remain open. This is operator-reported evidence; no independent host access. NO-GO.


## CI #118 and dedicated UID inventory; fixed independent second fixture
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47077718842 at d5516533f5703491f00c04664d11c045f450019f: macOS 15 ARM64 144153214913, Windows 144153215373, Ubuntu 144153215374 success. Raw logs confirm retained private preflight and publication guard denial; no Go FAIL/SKIP, all modules verified. Operator read-only process snapshot: eight PID/PPID/RUID/EUID/name rows, all PPID1 and RUID/EUID502: 7337 distnoted, 7338 mdbulkimport, 7339 cfprefsd, 7340 pkd, 7341 lsd, 7342 secd, 7343 containermanagerd, 7344 trustd. Names consistent with Apple per-user services, not independently verified executable identity or proof of historical failure, no Runner name observed. macOS launchctl(1) distinguishes user domain (may exist without login) and gui login domain; do not treat PPID1 as proof of GUI login or whitelist names. Reference https://manp.gs/mac/1/launchctl and https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html . Next operator review user/gui domain query status, login count and protected-system executable path classification only, no signals, bootout, reboot or account changes authorized. The current UID nonzero guard is unchanged. Prepare fixed separately installed cmd/p00-runtime-probe-v2 (diagnostics-v4), exclusive runtime-probe-v2/p00-job-stage.Probe002, shared pinned version probe; old v1 remains private and its fence absent (verify trusted ancestors, single stage, root ACL, exact preflight before fresh reservation and recheck old boundary on each guard). Distinct executable identity/path, no arbitrary scope or replay; guard UID aggregate recorded when available. No new host changes, no install, no actual Runner or live job. New CI pending, no local test claimed. A zero UID observation is required at every existing guard and is not containment. If Apple services recur during effective access/version, fail closed and retain second fixture; do not repeatedly create fixtures or bypass gate. NO-GO.


## CI #119 verified; operator-approved diagnostic-only same-UID policy (2026-12-03)
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47081346638 at 58ec1dc0f6e3e159517ad88693eedfe43d1ff7a7: Windows 144165812283, Ubuntu 144165812746, macOS 15 ARM64 144165813113 success. Raw logs confirm fixed probe scope/host/argument guards and hosted private preflight/publication guard denial; no Go FAIL/SKIP, all modules verified. Operator reported console UID501, cifleet UID502/GID20, zero who login sessions, user/502 reachable, gui/502 unavailable or unverified, nine matching processes (previous eight plus contactsd PID8849); seven executable paths classified system-path and distnoted/cfprefsd unverified-path. Not independent executable authentication, containment or proof of earlier failure. User explicitly chose A for the isolated credential-free Runtime Version Probe only and accepted same-UID interference residual risk; explicitly prohibited live Job. This is NOT consent to live Native boundary revision, production publication, JIT, account/service changes, cleanup or replacement. New fixed diagnostics-v4/p00-runtime-probe-v2 requires exact local --accept-same-uid-diagnostic-risk argument; separately approved install and fresh fixture execution still required. Only v2 after opt-in accepts valid nonzero numeric observations; failed/invalid snapshots, identity, production absence, retained v1 boundary, exclusive fresh scope, pinned tree, ACL and existing checks remain fail-closed. No process-name allowlist, no process signals beyond existing bounded own-child behavior, no reuse or release. Before/last guard/after numeric observations and sticky nonzero flag report actual counts; uid_snapshot_zero_after derived from the actual final snapshot, containment_verified=false and live_launch_enabled=false. Strict v1 and production PublishNativeRuntimeCandidate zero gate unchanged; no live CLI or Job launch changes. Added policy, consent, before/after and command guard regression tests. New CI pending; no local Go tests or Intel execution claimed. If diagnostic succeeds it does not authorize launch/cleanup, nor prove that the same UID cannot interfere with writable fixture files/processes. Retain all fixtures/tools. NO-GO.


## Intel Runtime Probe V2 — actual ACL/access success; version blocked (2026-12-03)
CI #120 run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47084730479 at 6c0881cfc8901213df1c873b1d024bf090bb3a61: macOS 15 ARM64 144177619823, Windows 144177620215, Ubuntu 144177620296 success. Raw logs verified consent/UID policy 11 subcases, before/after truthfulness, host/command guards, private preflight and publication denial; no Go FAIL/SKIP, modules verified. Operator reports clean native Go1.27.4 darwin/amd64 CGO=1 build, separately approved diagnostics-v4/p00-runtime-probe-v2 install root:wheel0700 7857088 bytes, SHA256 52561d74dca7c24d96a9c979a0a514d74563606bfcacb8bebfa251cc501f17f5; explicit local diagnostic-only opt-in. Probe exit1 phase=version; archive verified, manifest 11547, pinned Listener SHA256 80fd9a9e4d8b8c1d421199efda67dd922d787dd03245069430f88bf9c722d512, private_runtime/fixture_acl/effective_access all true; guard and before UID 8/8/8 snapshot_only=true, nonzero observed, diagnostic risk accepted=true, containment=false, live=false. version/post-version false, no final UID observation; no direct child exit/status captured. First retained fixture v1 and newly PUBLISHED fixture v2 retained; never reuse or release v2 reservation. Prior --version failure branch conflates start, nonzero exit, deadline and exact stdout mismatch; stderr discarded. Pinned upstream v2.338.2 Program.Main creates HostContext before command parsing; HostContext constructor calls LoadDefaultUserAgents, which reads .credentials if present and unconditionally requires nonempty valid .runner when present (IOUtil.LoadObject<RunnerSettings>(runnerFile,true) throws on empty). Existing empty config placeholders after effective access are therefore incompatible with reaching --version if initialization reaches this code; a strong source-backed incompatibility, not confirmed exact historical exception. Upstream references: https://github.com/actions/runner/blob/v2.338.2/src/Runner.Listener/Program.cs ; https://github.com/actions/runner/blob/v2.338.2/src/Runner.Common/HostContext.cs ; https://github.com/actions/runner/blob/v2.338.2/src/Runner.Sdk/Util/IOUtil.cs . Program also validates directory enumeration up every ancestor before command. Do not fill placeholders with fake credentials, bypass checks via environment, change ACL, delete configs, reuse or rerun existing fixture. Next inspect only bounded metadata/locally classified markers from retained v2 _diag, not raw log or credential files. Separate the unconfigured version-only layout from the one-shot JIT layout in design before any further execution; prior consent does not authorize a new published fixture. New bounded version-attempt classifier captures start status, waited exit code/reason, counts and exact stdout predicate, context and output-limit failure labels without raw stderr/stdout or paths. No launch/policy relaxation or changes to layout, no new installation or real Job; tests pending CI. NO-GO.


## CI #121 and private version-only layout separation
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47090228885 at ca19e773a8ec8b5547a95adb90e5f67638abdd6e: Ubuntu 144196913529, macOS 15 ARM64 144196913848, Windows 144196913883 success; raw logs confirm nine version failure classifications, bounded output, module verification and no Go FAIL/SKIP. Added internal materializeNativeVersionOnly and verifyNativeVersionOnlyTree on Unix using the existing pinned extraction/tree verification with a distinct exact placeholder set (_work/_diag only). No .runner/.credentials/.credentials_rsaparams or migrated config even empty; no extra root entries or symlink config. Existing sealed-only and JIT wrappers retain defaults; existing JIT and version-only verification mutually reject each other's layouts. Existing bounded metadata-only diag exception remains separate from prelaunch verification. Fourteen synthetic version layout cases plus reverse JIT rejection; no ACL publication, executable entry, new host install, new fixture or launch authorization. Existing v1/v2 fixtures and reservations unchanged. Tests pending hosted CI; no local execution claimed. Need separate version-only ACL/effective access and post-version verification tests, then new explicit operator approval for new fixture. NO-GO.


## CI #122 and hosted version-only publication boundary
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47098213332 at cd4b9401de8f05f9a8b0eda6aa1c9daf306f1738: Ubuntu 144224745366, Windows 144224745675, macOS 15 ARM64 144224745838 success; raw logs verify 14 layout cases on both Unix platforms, existing hosted preflight, no Go FAIL/SKIP and modules verified. New private namespace wrapper and version-only publication protocol native-version-only-publication-v1 use the same exclusive fence name but mutually reject the JIT protocol. Existing JIT public/library entry points and default layout remain unchanged. Version-only ACL publication is currently reachable only through hosted synthetic wrapper (daemon, opt-in, fresh /private/tmp/cifleet-version-only- scope); no physical diagnostic or production caller. No config ACL, only exact root and stage list/search/read attributes, stage exposed last. New hosted subtest uses actual distinct synthetic identities and inert archive, denied guard leaves private state, denies JIT path and cross-protocol verification/replay, denies config creation/case alias/payload writes/evidence access, checks ancestor listing and writable work/diag, rechecks full tree/ACL. Unix protocol regression checks both directions. Existing v1/v2 fixtures and reservations untouched. Pending CI, no local tests or actual Runner claimed. Post-version verification and fixed independent diagnostic remain open. New physical fixture execution requires separate operator approval. NO-GO.


## CI #123 and version-only post-version verification
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47099459037 at 8c4fc25b177d8dea57afa2d33084249feef3ed7e: macOS 15 ARM64 144229065875, Ubuntu 144229066374, Windows 144229066378 success. Raw logs show native version publication protocol, hosted ACL/access/config-denial/ancestor listing/JIT rejection, all modules verified, no Go FAIL/SKIP. Added read-only verifyPublishedNativeVersionOnlyAfter; only version-only policy admits bounded diagnostic log metadata after execution, never accepts JIT or enables launch. Verify exact version-only reservation, manifest, config absence, protected base/single-stage, root/stage ACL, payload ACL and work/diag ownership; inspect bounded diagnostic log group and no ACL, reobserve diagnostic metadata, never read log bodies. Existing strict prelaunch/JIT behavior retained. New hosted synthetic post-version cases: empty or valid diag, prelaunch rejects populated diag, rejects unexpected diag/work, unsafe log mode/group/ACL, config, wrong protocol; synthetic test restores its own data only. No actual Runner execution, no host changes, no new physical fixture, no new CLI or approval. CI pending. Independent fixed diagnostic integration and separate operator approval remain open. Same-UID interference and post-run snapshots not containment. NO-GO.


## CI #124 and independent version-only Intel diagnostic integration
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47101022528 at 5395085784466eff26512e9ab62b7fbf35a977a4: Ubuntu 144234497038, macOS 15 ARM64 144234497522, Windows 144234497691 success. Raw logs confirm hosted post-version verification, strict prelaunch rejection, unsafe diag/config/wrong protocol rejection, no Go FAIL/SKIP and all modules verified. Added fixed cmd/p00-version-only-probe at diagnostics-v5/p00-version-only-probe, independent runtime-version-only-v1/p00-job-stage.Version3; exact new local --accept-version-only-same-uid-risk opt-in, separately approved installation/execution still required. Intel root and dedicated UID502/GID20, protected executable/ancestors, production absence, retained v1 private boundary/full preflight and v2 published boundary/exact prior JIT reservation checked without reading mutable v2 content; this does not establish containment or grant reuse. New scope exclusive, pinned archive stdin, version-only protocol/ACL, fixed low-privilege effective access (all ancestors readable, config absent, work/diag writable, no payload/evidence mutation), exact official --version only, bounded output/child wait, post-version verifier and actual UID counts; attempt read-only post evidence even on version failure, no retry. No credentials, production publication or live JIT/Job; no prior fixture cleanup or modification. New host/consent/scope/CLI and synthetic process result tests pending CI. No local tests or Intel execution claimed. New execution requires operator approval including residual interference from retained published v2 and other same-UID processes. NO-GO.


## CI #125 and successful Intel version-only diagnostic — 2026-12-03

CI #125 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47102564211 at 7fdeadd5e4bb7d46d47c43f796f92542752cc6d7: Ubuntu amd64 job 144239811994, Windows amd64 144239812453, macOS 15 ARM64 144239812668 success. Raw logs confirm command/consent/host/fixed-scope tests, exact/mismatch/nonzero synthetic process observations, version-only publication and post-version checks, module verification and no Go FAIL/SKIP.

Operator-reported actual users-iMac build: native Go1.27.4 darwin/amd64 GOAMD64=v1 CGO_ENABLED=1, vcs.modified=false, revision 7fdeadd5e4bb7d46d47c43f796f92542752cc6d7, binary /Users/user/p00-version-only-build.XPGvhIyN/p00-version-only-probe, SHA256 86001ece7497221d13147e646456e936c4f030dd72468994c6c8134c4873c613. Separately approved local install/execution via APPROVE and --accept-version-only-same-uid-risk. Protected path checks, retained fixtures and production absence reported verified. At 20:16 local time, diagnostics-v5/p00-version-only-probe root:wheel 0700, 7870336 bytes, installed SHA256 identical. Pinned actions-runner-osx-x64-2.338.2 archive SHA256 109fff505a34014a7e8d1acb850c33d404811102f572b8fb9788e2fff013cc49 verified.

Actual result (operator terminal output):

```json
{"phase":"complete","guard_uid_snapshot":{"matching_processes":9,"real_matches":9,"effective_matches":9,"snapshot_only":true},"uid_snapshot_before":{"matching_processes":8,"real_matches":8,"effective_matches":8,"snapshot_only":true},"uid_snapshot_after":{"matching_processes":9,"real_matches":9,"effective_matches":9,"snapshot_only":true},"uid_nonzero_observed":true,"same_uid_diagnostic_risk_accepted":true,"containment_verified":false,"archive_verified":true,"manifest_entries":11547,"listener_sha256":"80fd9a9e4d8b8c1d421199efda67dd922d787dd03245069430f88bf9c722d512","private_runtime_verified":true,"fixture_acl_verified":true,"effective_access_verified":true,"version_verified":true,"version_attempt":{"started":true,"exit":{"code":0,"reason":"success"},"stdout_bytes":8,"stderr_bytes":0,"output_limit_exceeded":false,"expected_stdout":true},"post_version_tree_verified":true,"uid_snapshot_zero_after":false,"live_launch_enabled":false,"version_only_layout":true,"retained_private_boundary_verified":true,"retained_published_boundary_verified":true}
```

Probe exit 0. The pinned official Listener --version completed with exact expected stdout (2.338.2 plus newline) and zero stderr bytes. Actual protected unconfigured runtime, ACL publication, effective access and post-version tree verified under cifleet UID502/GID20. V1 private and V2 published boundary checks passed; all three fixtures retained at /Library/Application Support/CI-Fleet/p00/{runtime-probe-v1,runtime-probe-v2,runtime-version-only-v1}. This completes the credential-free Intel version-only milestone, not P00 live acceptance. The result supports separating unconfigured version and JIT layouts, but does not identify the historical V2 failure conclusively. The UID counts 8 before / 9 after are snapshots, not containment or evidence of which process appeared. Do not reuse or remove any fixture, release reservations, stop services, run another version test or change host ACLs to obtain zero UID count. No new install or execution needed for unchanged version-only milestone.

Remaining independent gates: (1) offline source-backed JIT initialization/config schema and write/delete/update compatibility review, including pre-HostContext initialization order; synthetic tests only, no real JIT credential; (2) explicit separate operator decision on trusted-private Native LIVE residual risk (diagnostic-only A approval does not cover it); (3) exact sandbox workflow/binding, durable operator approval source and production Supervisor launch-time verification; (4) separate native build/install approval and sandbox-only GitHub App Actions Write/dispatch authorization; (5) real single-job terminal evidence, quarantine/recovery and remote cleanup review; (6) routing/platform P00 acceptance. Existing production zero-UID gate and NO-GO remain unchanged. Next development can proceed offline without repeating diagnostic tests. No live launch, credential request, sandbox mutation, production publication or host changes authorized by this record.
