# 安全與信任模型

## 不可省略的邊界
- 預設不對公開 Repository 提供本地 Runner。官方警告公開 repo 的 untrusted workflow 風險；單純在 YAML 判斷 PR 或設定 GUI 白名單不能抵抗被修改的 workflow。
- Native 首版只允許明確信任且由使用者控制的私人 Repository，需注意 private fork/協作者及依賴供應鏈仍可能有風險。專用服務帳號、最小權限、獨立工作目錄，不讀取個人 home/SSH/keychain；不能聲稱抵抗同權限惡意程式。
- 對公開專案，先使用 GitHub-hosted；後續可研究隔離 VM、受保護的私人 build repo 或符合帳戶方案的 runner group/workflow 限制。必須驗證受信任 commit provenance、禁止未審查外部 PR、隔離網路及秘密、清除環境。沒有可強制的邊界就不開放。
- Runner 與 Agent/Controller 不共用管理憑證；Native 同主機亦須使用獨立 OS 帳號及檔案 ACL，避免 Runner 存取 Agent 管理 IPC、憑證與 socket。
- GitHub App 使用者自有，優先 selected repositories，安裝權限依實際 API 驗證。Runner 管理、metadata/read、變數編輯、Workflow PR 需要分開最小化權限；不預設授予所有 repo。憑證存在 OS secret store 或限制權限的加密配置；不得放進普通 TOML、日志或 artifacts。撤銷 Agent 後拒絕其連線。
- 一次性配對碼需短效、限次、驗證 Controller 身分；配對後 mTLS。遠端管理須登入；預設無公開 Internet 服務。
- 禁止任意 shell 型管理命令及未經驗證 Provider 參數；Agent 只執行受控 Runner lifecycle。不得掛載主機 Docker socket 或個人資料夾作為預設；資源識別防止誤刪其他 VM/Container。
- Release/部署可能有副作用，不能自動重跑；任何高風險操作必須顯示差異並有明確授權。
- Runner binary 更新/下載必須驗證官方來源與校驗，管理版本與安全更新；不得默默使用過期的不可接受 Runner。

## 驗收
S01 未配對、過期、撤銷 Agent 無法註冊；S02 日誌、DB、diagnostic 無 GitHub App 私鑰/JIT/token；S03 公開 Repository provisioning 被拒絕；S04 Runner 帳號不能讀管理資料；S05 陌生 VM/容器不被 cleanup；S06 Workflow 遷移須 preview/PR，無直接 main push；S07 Cloud fallback 不因斷線擅自啟用；S08 已知不受信任的 job 不進 Native；S09 依賴與 Runner 安全更新有可追蹤結果。
