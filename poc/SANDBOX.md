# P00 私人 sandbox 預檢（尚未實機驗證）

先完成無憑證 CI，再由使用者明確授權專用私人測試 repo。不要在公開的 ci-fleet-spec 使用 Native runner。不使用既有私人業務 repo，也不擅自建立/修改其他 repo。

1. 專用 GitHub App：只安裝至選定的測試 repo；權限依 GitHub 官方 Scale Set/REST 文件核對。先使用短效且僅涵蓋該 repo 的 installation access token。私鑰及 token 不傳入對話、不寫入 git。
2. 在本地透過安全憑證管理方式將短效 token 放入 CI_FLEET_INSTALLATION_TOKEN 環境變數；不要使用命令列參數或 shell history 保存 token。
3. 在專案根目錄執行 `go run ./cmd/p00-sandbox -repo OWNER/PRIVATE_TEST_REPO`。此命令只發送兩個 GitHub GET 請求，檢查安裝 token 的 repository 範圍及私有非 fork repository 狀態；不建立 Runner，不修改任何設定。成功只輸出三個布林欄位；失敗不輸出 API body 或 token。清除環境中的 token。
4. 通過預檢後仍須另外驗證 App 權限、Scale Set session/acquisition、JIT 和專用 OS 帳號隔離。未完成前不要執行 private-hybrid.yml.example。每次實際 provisioning 前重新檢查授權與 repo 可見性；本預檢不等於完整安全邊界。

目前不需要執行上述操作；等無憑證 CI 完成及實際 P00 live 工具就緒才開始。

## 唯讀 API 權限診斷（離線 CI 通過）
原本 scope 預檢通過後，可選擇 `go run ./cmd/p00-sandbox -repo OWNER/PRIVATE_TEST_REPO -check-permissions`。這會額外使用三個 GET：repository runner list、variables list、pull request list（各最多一筆）。分別檢查 Administration、Variables、Pull requests 的讀取能力。不會輸出變數值或 API 回應內容。讀取成功不等於具備寫入、JIT 或 Scale Set 權限。若有意維持最小權限，可只執行原 scope 預檢，不必為選用功能擴權。參考 https://docs.github.com/en/rest/actions/self-hosted-runners 、https://docs.github.com/en/rest/actions/variables 、https://docs.github.com/en/rest/pulls/pulls 。
目前尚未授權私人 repo，請勿執行 live 診斷或寫入 API。

## 清理安全設計
僅在持久化 ownership 記錄、repo/scale set/runner 身分匹配、啟動已阻斷、程序確定退出、工作終止證據存在、30 秒內觀測為 offline 且明確 non-busy 時，列為人工審查候選。Busy/online 保留；未知、資料過期或不一致隔離。這是純函式模型，不具備刪除操作；不可把名稱前綴視為 ownership 證明。正式清理需要可信 ledger、資源鎖、重新檢查 GitHub 與 host 實際狀態，且不得讓 Runner 再接受 Job。若不能排除競態，禁止自動刪除。API 逾時或 404 不直接等同於已清理。

## P00 SDK 查詢 smoke（尚未實測）
SDK v0.5.0 的 ListRunnerScaleSets 不是完全 GET-only：會先 POST 指定 repo 的 registration-token，再 POST /actions/runner-registration 換取短效 Actions service admin token。這兩步不建立實際 Runner 或 Scale Set。CLI 必須明確傳入 -allow-token-exchange 才能進行。使用同一份已通過 scope 預檢的短效 installation token；SDK 的 PAT constructor 在鎖定版本中將該值作為 Bearer 送至 registration-token endpoint。這是待驗證的 P00 相容性試驗，並非正式 GitHub App 自動簽章登入。若失敗不要改用權限更大的 PAT。Transport 限制 HTTPS、指定 repo 的 exchange、GitHub Actions service 子網域的 list GET；未知 endpoint 一律拒絕，禁止自動跟隨 redirect、禁止 SDK 一般重試。
 
操作者檢查清單（僅於無憑證 CI 通過且使用者明確授權後執行）：
- 建立或指定獨立私人測試 repo；不要使用公開開發 repo 或業務 repo。
- 建立專用 GitHub App，選定僅此 repo；依官方 REST runner registration-token 權限文件設定必要 Administration 權限。PR/Variables 權限只在需要時分開授予。
- 在本地安全取得短效 installation access token，避免貼入對話、shell history、git、CI logs。
- 先執行原本 scope 預檢，確認三個布林值均為 true。核實 repository runner group ID；未知則停止，不猜測。
- 從專案根目錄進入 poc/sdk：`cd poc/sdk`（切換至鎖定 SDK 的獨立 Go module），再執行 `go run -mod=readonly ./cmd/p00-sdk-smoke -repo OWNER/PRIVATE_TEST_REPO -runner-group-id VERIFIED_ID -allow-token-exchange`（以同一 token 交換短效認證並查詢 Scale Set，不建立、刪除或啟動 Runner）。將 VERIFIED_ID 替換為確認的非負整數。
- 回報成功的布林證據或固定錯誤訊息即可；不得回傳 token 或原始 API response。使用後清除 token。
- 後續寫入測試（建立專用 Scale Set、JIT、Session、實際 Runner、回收）尚未提供，不在本步執行；需另行驗證清理與 ownership。

CI #7 三平台離線測試已通過（https://github.com/jason22432150/ci-fleet-spec/actions/runs/46555626381）。目前仍無真實 sandbox 授權或憑證。下一步由操作者指定專用私人 repo，先完成兩個 GET 的 scope 預檢；只有確認 runner group ID 且明確批准短效認證交換後才執行 SDK 查詢。不得把 CI 通過視為 live API 通過。

## 已授權的私人測試環境（2026-12-01）
指定 jason22432150/ci-fleet-sandbox，repo ID 1478892166，已確認 private、non-fork、未封存停用。測試範本位於 sandbox 的 p00/private-hybrid.yml.example，尚未啟用。主 repo 即使改為 private 仍禁止 Native Runner。

### GitHub App 本地範圍驗證（CLI 三平台離線 CI 已通過）
在 https://github.com/settings/apps/new 建立專用 App，名稱自訂，Homepage URL 可填 sandbox URL，Webhook Active 關閉，不啟用 OAuth callback 或 user authorization。Repository permissions 先給 Administration read-only（metadata 自動 read），其他權限 No access；Only on this account。安裝選 Only select repositories 且僅 ci-fleet-sandbox，產生 PEM 存於本機專用目錄（不要放在 git repo 或同步磁碟）。後續實際 registration token 交換需另外授予 Administration write，不提前擴權。

本機 Go 環境、在 ci-fleet-spec 根目錄執行：
`go run ./cmd/p00-app-scope -app-id APP_ID -private-key /path/to/local.pem`

APP_ID 為 GitHub App General 顯示的 App ID 或 Client ID；-private-key 只傳檔案路徑，不傳私鑰內容。程式簽署短效 JWT、發出指定 repo 的 installation 查詢並換取短效且限 scope/唯讀權限的 token，隨後驗證 repo 身分，只輸出三個布林值。不輸出 token 或 PEM。成功不表示具備 Runner 註冊或 Scale Set 權限。CI #9 已通過，可在本機執行唯讀範圍預檢；尚未完成 live 驗證。官方文件：https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app

CI #9 實際三平台 logs 已確認 JWT 簽章及 token scope 模擬測試通過：https://github.com/jason22432150/ci-fleet-spec/actions/runs/46589754606 。成功時僅回報 single_repository、private_non_fork、metadata_matches 三個布林值；失敗只回報固定錯誤訊息。不得回傳私鑰或 token。此階段不需要 Administration write，也不啟用 workflow。

## 2026-12-01 — 真實 App scope 預檢成功（操作者回報）
已取得三個 true，唯讀 token scope 預檢通過。仍未驗證 Scale Set API。

### 下一步：SDK 查詢（CI #10 離線測試通過）
官方 registration-token API 需要 Administration write，僅對此專用 App、僅 sandbox 修改 Administration 為 Read and write，若 GitHub 要求核准新增權限則確認安裝範圍後核准。保留 Metadata read，其他權限不變。此權限變更需使用者親自確認。原唯讀 CLI 仍只申請 read token。新版 SDK CLI 使用同一 PEM 在程序內簽署 JWT 並申請只限指定 sandbox 的 administration write token，不輸出憑證、不建立或刪除 runner；兩次 SDK 認證交換須明確 opt-in。預設 runner group ID 1 依 v0.5.0 官方範例，仍需實際驗證。CI #10 已通過；使用者確認專用 App 權限與安裝範圍後才執行：

`cd poc/sdk`
`go run -mod=readonly ./cmd/p00-sdk-smoke -repo jason22432150/ci-fleet-sandbox -runner-group-id 1 -app-id 6003992 -private-key /path/to/local.pem -allow-token-exchange`

成功回報 scope 與 scale_set_list_read 布林值即可。失敗停止，不換更大權限 PAT、不開放所有 repo、不啟用 workflow。不需要把 token 放入環境變數。該命令只支援已授權的 sandbox；未通過 live list 前不建立 Scale Set。 

CI #10：https://github.com/jason22432150/ci-fleet-spec/actions/runs/46594598236 。三平台 App scope 與 SDK transport 測試均通過。此為離線驗證，真實 SDK list 仍待操作者本機輸出證據。SDK module 要求 Go 1.27.3（Go 自動工具鏈下載可能需要網路）；若版本或 API 錯誤，先停止並回報固定錯誤訊息，不提供憑證。

## SDK token exchange troubleshooting
If the local SDK CLI returns "installation token exchange rejected", check the dedicated App registration Administration permission and the installed App's approval of the new permission separately. At https://github.com/settings/installations locate CI-Fleet-P00, review the requested permissions and approve only the intended Administration write on ci-fleet-sandbox. Do not grant access to other repositories. The updated CLI checks installed Administration write before requesting the token, and reports only the numeric HTTP status on exchange rejection. No raw API response or credential is printed. No Scale Set list is attempted on rejection. See https://docs.github.com/en/apps/maintaining-github-apps/modifying-a-github-app-registration .

CI #11 three-platform offline diagnostics passed: https://github.com/jason22432150/ci-fleet-spec/actions/runs/46595399280. If the generic rejection lacks an HTTP status, verify the checkout contains commit 09fa804255eaf9c5d2fd44ae6555dcb54aadbc01 or its descendant, and the source contains the HTTP-status diagnostic. Do not assume the permission hypothesis is proven. Retry only the scoped diagnostic and report its sanitized output.

## 真實 SDK list 已通過（操作者回報）
四個 true，確認指定 repo/group 的 credential exchange 與 list 成功。下一階段先驗證空 Scale Set 的建立、身分檢查、零統計、刪除及刪除後清單確認。新增 -allow-empty-set-lifecycle（另需 -allow-token-exchange），僅限指定 App/sandbox/group 1。程式不啟用 workflow、不開 session、不建立 JIT/Runner、不執行 CI。此模式會建立與刪除一個真實資源，須先確認 sandbox 無其他操作者或 workflow、取得使用者明確同意，且本次 CI 通過後才執行。碰到未知結果或零統計無法確認，保留資源供人工核對；記錄非敏感名稱與 ID，不直接重跑。尚未實測、不等同正式回收機制。

CI #12 三平台實際 logs 已通過 TestEmptyLifecycle 六個案例與 TestLifecycleTransport：https://github.com/jason22432150/ci-fleet-spec/actions/runs/46598797785 。連接器無法查詢 sandbox workflow 清單，操作者須先確認無啟用 workflow、無其他操作者，再明確同意本次建立及刪除。於本機執行新增旗標 -allow-empty-set-lifecycle；失敗或中斷保留名稱與 ID，勿盲目重試。尚未完成 live lifecycle。

## Lifecycle create failure (SDK query compatibility)
操作者回報 planned name ci-fleet-p00-empty-cab3917b6c29694f9f944306、建立結果不明。原 transport 拒絕 SDK 自動加上的 api-version=6.0-preview，已修正精確 query allowlist；CI 待驗證。先用新增 -inspect-set ci-fleet-p00-empty-cab3917b6c29694f9f944306（不得同時加 -allow-empty-set-lifecycle）查詢指定名稱。保留 -repo、-runner-group-id、-app-id、-private-key、-allow-token-exchange。此模式只交換認證、列出集合並過濾名稱，不會建立或刪除任何集合。回報 found、ID、group_id、statistics_present、statistics_zero；found=false 僅表示當次清單未找到。若存在或查詢不明確，不可重跑 lifecycle。待 CI 通過才執行。

CI #13 已通過三平台實際 logs 驗收：https://github.com/jason22432150/ci-fleet-spec/actions/runs/46600211503 。可執行唯讀 -inspect-set 模式（保留認證交換旗標，不加 lifecycle 旗標）。本次僅允許查詢，found=false 表示當次指定 group 清單未找到，仍須審查結果再決定後續操作；found=true 或錯誤均停止，不刪除、不重試建立。尚未完成真實生命週期驗收。

## 真實空白集合生命週期通過（操作者回報）
ID 1、名稱 ci-fleet-p00-empty-6f82fadbe02b299f1c01cfca，四個 lifecycle true。原未知名稱尚無唯讀查詢輸出，下一個 session 模式先檢查它是否存在，存在或不明確則停止且不建立。新增 -allow-empty-session-lifecycle（不可同時使用 inspect 或原 lifecycle flag），CI 待通過。僅在 Sandbox 無其他操作者或工作、使用者同意建立/關閉 session 及建立/刪除本次空集合時執行。此模式不 poll、不 acquire、不 JIT、不啟動 runner、不觸發 workflow，錯誤保留資源並回報名稱及 ID，勿盲目重試。Session queue URL/token 不輸出。

CI #14 三平台實際 logs 已通過 Session 三組測試及 module verification：https://github.com/jason22432150/ci-fleet-spec/actions/runs/46606280995 。確認 sandbox 無其他操作者、無工作且明確同意本次建立及關閉 session、建立及刪除新空集合後，可於 poc/sdk 執行 -allow-empty-session-lifecycle 搭配既有 App 認證及 -allow-token-exchange。原未知名稱若存在或查詢失敗即停止。成功須回報 prior_absent、session_created、session_empty、session_closed 及 lifecycle 四個 true。失敗保留名稱及 ID，不重試或盲目刪除。不輸出憑證。不代表真實 session 已驗收。

## 真實 Session 生命週期通過（操作者回報）
ID 2，名稱 ci-fleet-p00-empty-8143c714cd9e012da47cdb9a，八個 true，prior ambiguous 名稱未出現在指定 group 清單。下一步 -allow-zero-capacity-poll（不可同時加其他模式旗標），只在 CI 通過、Sandbox 無其他集合/操作者/工作且明確同意建立及清理新空集合與 session 後執行。單次 GetMessage(cursor=0, maxCapacity=0)，允許精確 session queue URL 與 matching bearer，不回報 URL/token，不 ack、不 acquire、不 refresh、不 JIT、不啟動 runner、不派送 workflow。預期 poll_completed=true、poll_empty=true、poll_outcome=no_message 或 zero_statistics 並原八個 true。若不支援 queue host、逾時或有未知工作狀態，停止保留名稱與 ID，勿重試。此非完整 listener loop 或 durable recovery。

CI #15 三平台實際 logs 已通過零容量輪詢測試、網址驗證、失敗保留、回歸測試及 module verification：https://github.com/jason22432150/ci-fleet-spec/actions/runs/46608065326 。可於操作者確認獨占且無活動的 Sandbox 並同意建立/清理本次空集合與 session 後，使用 -allow-zero-capacity-poll 配合既有 App 認證及 -allow-token-exchange。整體 timeout 四分鐘，實際輪詢可能等待至 SDK 的兩分鐘上限。不執行 workflow、不啟動 runner。失敗保留名稱和 ID，不重跑；不回傳 queue URL 或 token。真實輪詢尚未驗收。

## 真實零容量輪詢通過（操作者回報）
ID 3，名稱 ci-fleet-p00-empty-4114feb8aebeae534a296ec4，十個 true、poll_outcome=no_message。接著先驗證未啟動 JIT Runner 的建立及回收，避免認領工作後無可用 Runner。新增 -allow-unstarted-jit-lifecycle，CI 待通過。僅限空集合清單、獨占且無活動的 Sandbox，須明確同意新集合與 JIT Runner 建立/清理。JIT config 不輸出、不存檔、不執行；以 SDK 身分、集合無工作統計、REST exact ID/name offline/busy=false 核實後才移除本次 Runner，確認名稱不存在，再清理集合。REST 對 Scale Set Runner 的可見性尚未實測，404 不代表清理完成。錯誤保留名稱與 ID，不重試或盲目刪除。不啟動本機 Runner、不派送 Workflow、不認領工作。

CI #16 三平台實際 logs 已通過 JIT lifecycle 八種案例、transport、統計、既有功能回歸及 module verification：https://github.com/jason22432150/ci-fleet-spec/actions/runs/46609359804 。操作者確認獨占、無工作、無既有 Scale Set 的 sandbox 並明確同意建立與回收本次新集合及未啟動 Runner 後，可執行 -allow-unstarted-jit-lifecycle 搭配既有 App 認證及 -allow-token-exchange。若 REST 查詢 404 或其他錯誤、身分或狀態不明，保留名稱與 ID，停止，不重跑或刪除。JIT config 不得輸出、存檔或啟動。真實 JIT lifecycle 仍待操作者回報。

## 真實未啟動 JIT Runner 通過（操作者回報）
Scale Set ID 4、Runner ID 2、九個 true，成功證明本次 JIT 設定產生、SDK 身分與 REST offline/nonbusy 查詢、移除及不存在確認。未啟動 runner、未認領工作。下一階段 Native Runner 安全前置驗證，先用官方固定版本 archive checksum、專用帳號與受控目錄，詳見 poc/native/README.md。實際 launch、job acquisition 仍未完成。不得將管理 PEM 交給 Runner 帳號。
