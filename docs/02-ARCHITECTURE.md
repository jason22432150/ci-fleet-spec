# 系統架構

## 模組與技術
Go Controller/Agent/CLI；Tauri 2 + React + TypeScript 桌面介面，與 Web Dashboard 共用前端；SQLite WAL 單 Controller；REST 管理 API、WebSocket 狀態、gRPC mTLS Agent 通訊；TOML 本地設定，機密另存。Monorepo。先使用內建 Provider，不做第三方動態插件市場。背景服務與 GUI 分離。預設 Web API 僅 loopback；遠端管理必須明確開啟及驗證。

```mermaid
flowchart TD
  G[GitHub Actions] -->|runs-on hosted label| H[GitHub-hosted Runner]
  G <-->|Scale Set session / JIT| C[Controller]
  U[Desktop / Web / CLI] --> C
  C --> D[(SQLite)]
  A1[macOS Agent] <-->|mTLS| C
  A2[Linux Agent] <-->|mTLS| C
  A3[Windows Agent] <-->|mTLS| C
  A1 --> R1[Native / Tart later]
  A2 --> R2[Native / Docker later]
  A3 --> R3[Native / Hyper-V later]
  R1 <--> G
  R2 <--> G
  R3 <--> G
```
Agent 主動建立連線，Controller 不需要公開 Internet endpoint；各 Runner 直接與 GitHub 通訊。Controller 只維護需求與資源配置，GitHub 決定 Job 給哪個閒置 Runner。無 inbound webhook 作為必要依賴。

## 領域模型
GitHubInstallation、RepositoryBinding、RoutingPolicy、BuildProfile、RunnerPool、PhysicalHost、Agent、ExecutionEnvironment、CapacityReservation、RunnerInstance、JobObservation、AuditEvent。Pool 依 repo/org scope + trust boundary + profile 建立，不假設個人帳號能跨 repo 共用同一 GitHub Scale Set；實體容量由 Controller 共用。每個 Pool 只允許一個受控 listener；備援 Controller 未實作前禁止同時啟動另一個管理相同 pool 的 Controller。

## 路由
優先序：安全／明確禁用 > job > workflow > repository > global。未遷移 job 完全不變。對每個可識別的原始 hosted label 建立映射，保留原始 OS/arch/版本，禁止無提示將 x64 切成 arm64。範例（私有、已授權、且 ARM64 相容的 macOS Job）：

```yaml
jobs:
  mac:
    runs-on: ${{ vars.FLEET_MACOS_ARM64 || 'macos-15' }}
    steps:
      - run: echo "macOS build"
  linux:
    runs-on: ubuntu-latest
    steps:
      - run: echo "Linux build"
  windows:
    runs-on: windows-latest
    steps:
      - run: echo "Windows build"
```
此為語法示例，不可直接視為任意 workflow 的安全遷移。原始 hosted label 必須依 repo 實況與 GitHub 支援表確認；空變數 fallback 是「未設定時使用原本 hosted label」，不是離線回退；若 Local Only 不能接受任何雲端費用，產生明確 local label 而非此 fallback 寫法。多種既有 label、群組、expression、matrix、reusable workflow、job container/service 等不確定的情況標示需審查。只對確認支援的 YAML 提 PR；保留原檔/原值/commit 以回復。變數更新不保證影響已開始的 workflow。

進階動態路由：在 hosted 前置 job 或其他受控觸發器決定 `needs` output，需有安全可達的狀態來源，不能假定 GitHub-hosted 可連私人 LAN；可評估 Controller 主動發布短效狀態至 GitHub、或使用受保護的 dispatch 流程。排隊後不透明改派，部署/發布禁止自動重跑。Cloud Preferred 的「必要時本地」也不承諾獲得 GitHub 雲端即時容量。任何付費回退需顯式允許；產品不能保證 GitHub 帳單為零，帳戶端預算另設。

## Scheduler
- Hard filter：online、非 draining、profile/OS/arch/SDK、信任範圍、可用磁碟、電源策略、主機預算、Provider readiness。
- 首版 soft score：可用資源與使用者優先權；容量/最少負載優先，穩定 tie-break。溫度與活動偵測不可用時顯示 unknown，不能假設正常。
- Controller 原子保留 host 與 pool slot；Agent 再次驗證容量。lease + idempotency key 防重複。共用 host group 內總量限制。資源不足不搶占正在執行的 Job。
- Scale Set listener 使用最新 TotalAssignedJobs（含執行中），不是累加事件數；依可供應容量、已執行/建立中的 Runner、目標限制 reconcile；report maxCapacity；忙碌 Runner 不因縮容銷毀。
- 多 pool 同時競爭資源時，全域排程器分配可供應額度；若需要縮減 capacity，先停止新建，不隨意殺正在跑的 Runner。

## Runner 生命週期
Requested → Reserved → Provisioning → Ready → Busy → Cleaning → Removed；異常標記 Failed/Unknown/Quarantined。JIT secret 僅短暫存在、不可寫入一般日誌或資料庫。唯一 owner ID 標示受管理資源。只清除可驗證屬於 CI-Fleet 的環境；未知狀態隔離並人工診斷。Agent 斷線不立刻重派其 busy slot，避免雙重資源分配。Controller 重啟從 DB、Agent inventory、GitHub 真實狀態 reconcile。GUI 關閉不停止背景服務。Drain 禁止新建，等待 active 工作；停止流程不得將工作假標為成功。

## Provider 接口
Probe, ValidateProfile, EstimateCapacity, Provision, Start, Inspect, Drain, Destroy, Recover。第一階段 Native 使用官方 Runner、專用 OS 帳號和獨立 work dir。沒有 VM 等級隔離；不同 repo 的 Native 環境仍可能互相影響。Docker/Tart/Hyper-V/PVE 等模組逐一驗證 guest OS、SDK、授權、網路、儲存及清理。交叉編譯是 build capability，不改寫 runner 實際 OS；測試與打包依原生需求選擇。

## 資料與擴充
SQLite schema migration、定期備份（含一致性與密鑰恢復流程）、結構化日誌及有限保留。快取未來依 repo/trust/OS/arch/toolchain 區隔；不得共用不可信任寫入。API 事件供 CI-AutoPilot 消費，但產品獨立。版本發布以各平台 GitHub-hosted CI 起步，避免 bootstrap 依賴尚未完成的自身 Runner。
