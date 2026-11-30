# CI-Fleet — 開發規格套件 v1.0

狀態：架構基線，尚未實作或實機驗證。日期：2026-11-30。

CI-Fleet 是自架、跨平台、模組化的 GitHub Actions 本地／雲端混合 Runner 管理工具。先支援一台 Mac 即可運作，再擴充至多主機。GitHub 仍掌管 Workflow、Job、Secrets、Artifacts 與結果。

閱讀順序：
- docs/01-PRD.md：產品需求與範圍
- docs/02-ARCHITECTURE.md：系統架構、調度、路由與資料模型
- docs/03-SECURITY.md：信任邊界與安全驗收
- docs/04-ROADMAP.md：里程碑、待辦及驗收條件
- docs/05-POC.md：技術驗證與官方參考資料
- AGENTS.md：交給開發 Agent 的執行規範

所有版本號、Issue ID、設定及範例均為規劃，不代表 GitHub 上已存在的資源。
