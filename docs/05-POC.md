# 技術驗證清單

| 項目 | 需要證明 | 失敗時方案 |
|---|---|---|
| Scale Set | GitHub.com repo scope、App auth、long poll、maxCapacity、JIT 一次性 job；0→N→0 | 傳統 REST JIT + workflow_job 事件/受限 API polling，重新驗證權限、限流與零閒置能力；不宣稱完全等價 |
| Routing | vars、matrix、needs、原始 label/arch 相容；靜態路由回復 | 只支援明確可安全改寫的字面 label，其餘人工審查 |
| Auth | App repo installation、runner API、variables、PR 權限分別驗證 | 最小範圍 PAT 或拆分功能權限，禁止擴大為所有 repo |
| Native | macOS ARM64、Linux x64、Windows x64 官方 Runner 與 service account、取消清理 | 該平台標為未支援或要求隔離 Provider，不偽造通過 |
| Recovery | 重啟、租約過期、重複訊息、忙碌 runner 狀態 | quarantine / 人工診斷，禁止未知資源刪除 |
| Public repo | 驗證 GitHub 端可強制的限制及 VM 隔離 | 預設維持 hosted 或私人 build repo；首版不開放 |
| Dynamic hybrid | hosted preflight 可安全讀取短效狀態，stale failure policy | 維持靜態 route；不承諾透明遷移 |

## 官方來源（規格核對日期 2026-11-30）
- https://github.com/actions/scaleset — 官方 Go Client，Public Preview、統計、JIT、repo/org scope。
- https://docs.github.com/en/actions/reference/runners/self-hosted-runners — queue timeout、ephemeral、autoscaling、updates。
- https://docs.github.com/en/actions/reference/workflows-and-actions/contexts — runs-on contexts。
- https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax — workflow syntax。
- https://docs.github.com/en/actions/reference/security/secure-use — public repo security warning。
- https://docs.github.com/en/rest/actions/self-hosted-runners — REST JIT 與權限。
- https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/manage-access — runner groups。
- https://docs.github.com/en/actions/concepts/billing-and-usage — 計費與免費範圍；儲存、付費 runner 等另計。
- https://github.com/ysya/runscaler — 參考架構，非已整合的依賴。

文件核對不代表實際 API PoC 或硬體驗收已執行。
