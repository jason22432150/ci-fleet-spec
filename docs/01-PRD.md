# PRD — CI-Fleet

## 產品定位
開源、自架、無強制訂閱，不依賴 Kubernetes 或產品專屬雲端。面向個人開發者及小團隊。採模組化混合架構（已確認 C）。

## 使用情境
1. 一台 Mac：macOS 本地，Linux/Windows 留在 GitHub-hosted。
2. 多主機：Mac、Linux、Windows 任意組合，Controller 集中管理。
3. 一台實體主機多環境：PVE 上 Linux/Windows VM，或 Windows + WSL2。實體主機資源共用，禁止重複計算。
4. 同平台多節點：依容量、優先權、相容性分配。允許專用、共享、閒置、維護模式。
5. 原有 GitHub Workflow、PR、結果、Artifacts 使用方式保持不變；只遷移確認過的路由。

## 必要需求（v0.1.0 Alpha）
- R01 單一產品支援 All-in-One、Controller Only、Agent Only；CLI/headless 及基本桌面管理。
- R02 macOS/Linux/Windows x64 或 arm64 依實際官方 Runner 與 OS 支援矩陣標示；首批實機目標 macOS ARM64、Linux x64、Windows x64。
- R03 多 Agent 配對、撤銷、資源回報、離線偵測；Controller 重啟可重新同步。
- R04 多 Repository 與多 GitHub App installation 資料模型；首版先支援 GitHub.com repository scope、GitHub App；PAT 僅作選用備援。
- R05 各平台獨立 Local Only / Cloud Only，支援全域預設及 repository/workflow/job 覆寫。Cloud Only 不建立本地 Runner。
- R06 Build Profile 與 Runner Pool；OS/arch/SDK/信任範圍為硬性條件，容量與優先權為軟性排序。
- R07 GitHub Scale Set + JIT 一次性 Runner，0 至 N；不自行分派特定 GitHub Job，不把本地佇列當 GitHub 真相。
- R08 Native Provider 僅受信任的私人專案；執行目錄、帳號、程序清理，並明示不等同 VM 隔離。
- R09 Workflow 掃描、支援的 runs-on 遷移、差異預覽、PR、還原；不修改未理解的 YAML。
- R10 主機 CPU/RAM/磁碟、最大並行、暫停/Drain、Runner 狀態及 GitHub 結果連結；無虛假進度。
- R11 系統服務、GUI 關閉不中斷；基本安裝/移除、診斷、資料備份。
- R12 不自動花費額外 GitHub 費用，不自動重試部署/發布，不自動開放公開專案本地執行。

## 後續模組
Docker、Tart、Hyper-V、Proxmox、KVM、Podman、WSL2、共享快取、Warm Pool、動態雲端路由、電源管理、CI-AutoPilot 事件接口、自動更新。公開 Repository 本地執行需另有隔離、GitHub 端權限控制和安全驗收，不是 Native 首版功能。

## 首次使用
安裝 → 選角色 → 設定 GitHub App → 選私人測試 Repository → 偵測環境 → 選平台路由 → 預覽 PR → 觸發測試 → Dashboard 驗收。可保留所有 Job 在雲端，也可只遷移 macOS。預設不改任何既有 Workflow。

## 非目標
自製 CI 語言、取代 GitHub 日誌/Artifacts/Secrets、透明遷移執行中的 Job、企業級 HA、內建商業映像散布、無條件付費回退。
