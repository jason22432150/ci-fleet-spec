# 開發 Agent 規範

- 先讀 README 與 docs 全部內容。使用繁體中文回報。以 GitHub-hosted CI 建置本專案，不依賴尚未完成的 CI-Fleet。
- 依 P00→M01→M07 推進。先驗證 GitHub API，不自行重寫 Actions Runner。鎖定 Preview SDK 版本，抽象 Backend interface，避免過早實作第二套完整 backend。
- 優先完成 Mac 本地 + Linux/Windows cloud 的垂直切片，再完成多主機。小型變更、測試及文件一同提交。避免不必要的 workflow、branch 及企業級元件。
- 不擅自修改使用者其他 Repository、不要求貼 secret、不自動允許公開 repo runner、不自動產生額外付費雲端回退。高風險操作需明確使用者批准。建立 PR 預覽遷移。
- 每輪回報實際檔案、commit、CI URL、狀態與未驗證事項。不得把模擬/單元測試稱為實機驗收。
- 狀態標記每輪只使用一個：[AUTO:CONTINUE]、[AUTO:WAIT_CI]、[AUTO:HUMAN_REQUIRED]、[AUTO:COMPLETED]、[AUTO:CONTEXT_LIMIT]、[AUTO:BLOCKED]。如需人工憑證或硬體驗收，說明原因與操作，避免索取機密。無已提交 CI 不用 WAIT_CI。
