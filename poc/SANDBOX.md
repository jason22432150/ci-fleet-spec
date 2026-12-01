# P00 私人 sandbox 預檢（尚未實機驗證）

先完成無憑證 CI，再由使用者明確授權專用私人測試 repo。不要在公開的 ci-fleet-spec 使用 Native runner。不使用既有私人業務 repo，也不擅自建立/修改其他 repo。

1. 專用 GitHub App：只安裝至選定的測試 repo；權限依 GitHub 官方 Scale Set/REST 文件核對。先使用短效且僅涵蓋該 repo 的 installation access token。私鑰及 token 不傳入對話、不寫入 git。
2. 在本地透過安全憑證管理方式將短效 token 放入 CI_FLEET_INSTALLATION_TOKEN 環境變數；不要使用命令列參數或 shell history 保存 token。
3. 在專案根目錄執行 `go run ./cmd/p00-sandbox -repo OWNER/PRIVATE_TEST_REPO`。此命令只發送兩個 GitHub GET 請求，檢查安裝 token 的 repository 範圍及私有非 fork repository 狀態；不建立 Runner，不修改任何設定。成功只輸出三個布林欄位；失敗不輸出 API body 或 token。清除環境中的 token。
4. 通過預檢後仍須另外驗證 App 權限、Scale Set session/acquisition、JIT 和專用 OS 帳號隔離。未完成前不要執行 private-hybrid.yml.example。每次實際 provisioning 前重新檢查授權與 repo 可見性；本預檢不等於完整安全邊界。

目前不需要執行上述操作；等無憑證 CI 完成及實際 P00 live 工具就緒才開始。

## 唯讀 API 權限診斷（CI 待驗證）
原本 scope 預檢通過後，可選擇 `go run ./cmd/p00-sandbox -repo OWNER/PRIVATE_TEST_REPO -check-permissions`。這會額外使用三個 GET：repository runner list、variables list、pull request list（各最多一筆）。分別檢查 Administration、Variables、Pull requests 的讀取能力。不會輸出變數值或 API 回應內容。讀取成功不等於具備寫入、JIT 或 Scale Set 權限。若有意維持最小權限，可只執行原 scope 預檢，不必為選用功能擴權。參考 https://docs.github.com/en/rest/actions/self-hosted-runners 、https://docs.github.com/en/rest/actions/variables 、https://docs.github.com/en/rest/pulls/pulls 。
目前尚未授權私人 repo，請勿執行 live 診斷或寫入 API。

## 清理安全設計
僅在持久化 ownership 記錄、repo/scale set/runner 身分匹配、啟動已阻斷、程序確定退出、工作終止證據存在、30 秒內觀測為 offline 且明確 non-busy 時，列為人工審查候選。Busy/online 保留；未知、資料過期或不一致隔離。這是純函式模型，不具備刪除操作；不可把名稱前綴視為 ownership 證明。正式清理需要可信 ledger、資源鎖、重新檢查 GitHub 與 host 實際狀態，且不得讓 Runner 再接受 Job。若不能排除競態，禁止自動刪除。API 逾時或 404 不直接等同於已清理。
