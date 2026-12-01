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
