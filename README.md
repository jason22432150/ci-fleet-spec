# CI-Fleet — 開發規格套件 v1.0

狀態：P00 真實 Job NO-GO；macOS x64 Idle JIT 與部分實機診斷已驗證。M05/M06 離線模型已有 hosted 測試證據，正式 Controller/Agent、三平台服務安裝及 Alpha 未驗收。最新已驗證的 CI #270（R24，Attempt 2）九個 Job 全部成功，RustSec 嚴格雙重稽核與隔離回復演練通過；不代表實機、發布或 Alpha 驗收。更新：2026-12-08。

CI-Fleet 是自架、跨平台、模組化的 GitHub Actions 本地／雲端混合 Runner 管理工具。先支援一台 Mac 即可運作，再擴充至多主機。GitHub 仍掌管 Workflow、Job、Secrets、Artifacts 與結果。

閱讀順序：
- docs/01-PRD.md：產品需求與範圍
- docs/02-ARCHITECTURE.md：系統架構、調度、路由與資料模型
- docs/03-SECURITY.md：信任邊界與安全驗收
- docs/04-ROADMAP.md：里程碑、待辦及驗收條件
- docs/05-POC.md：技術驗證與官方參考資料
- AGENTS.md：交給開發 Agent 的執行規範

所有版本號、Issue ID、設定及範例均為規劃，不代表 GitHub 上已存在的資源。

P00 實際證據：docs/06-P00-RESULTS.md；Native 前置驗證：poc/native/README.md。

最新整合差距與下一步：[M06-08 離線驗收及 MVP 關鍵路徑](docs/75-M06-OFFLINE-ACCEPTANCE.md)。
