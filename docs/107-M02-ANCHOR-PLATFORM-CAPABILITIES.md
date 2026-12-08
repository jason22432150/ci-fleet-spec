# M02-R2F4E — 跨平台外部安全錨點能力評估

狀態：DESIGN REVIEW / AWAITING OPERATOR APPROVAL。僅研究與設計，未選定正式後端，未新增系統 API、第三方依賴或主機操作。

## 前置驗收

CI #236 at ee70c3a51edc7b881e41d19a8d8b7e81b79232ca: https://github.com/jason22432150/ci-fleet-spec/actions/runs/47608710783 . Eight of nine jobs passed. Windows 145953187034, macOS 145953187011 and Linux 145953187055 all passed TestSQLiteIdentityBackupExactBytesAndAnchorOrdering, TestSQLiteIdentityBackupState, TestSQLiteIdentityDurableSessionAndRevocation and TestSQLiteIdentityDurablePairingLifecycle. All three native Go/SQLite integration matrices passed. RustSec 145953187085 remains the only failed job; exact lock-only chrono 0.4.45 unmaintained candidate RUSTSEC-2026-0543 is NOT APPROVED; no waiver.

## 1. 威脅模型與保證邊界

目標：當攻擊者或操作錯誤只能回復 SQLite 資料庫／備份，卻不能回復獨立錨點時，拒絕重新信任舊身分、舊撤銷狀態或舊 Session fencing generation。

不承諾抵抗同時控制 OS 管理員/root、可重設 TPM/安全硬體、可回復整個可信執行環境，或可控制獨立遠端見證服務的攻擊者。這些能力必須在部署威脅模型中明確列出。

錨點缺失、重設、版本不符、授權失敗、讀回不一致、交易狀態不明時，一律 Recovery Required；不得從 SQLite、備份、普通設定檔或使用者輸入自動重新建立可信錨點。

## 2. 平台能力評估

### macOS

Apple Secure Enclave 可在支援的硬體內建立及使用不可匯出的私鑰；官方文件列出支援條件，且只支援 P-256 金鑰及簽章／ECDH 操作。Keychain 的 WhenUnlockedThisDeviceOnly 項目不會遷移到另一台裝置。

這些能力可保護簽章金鑰，但不是公開可用的通用單調計數器或 NV counter。不能把 Secure Enclave 簽章本身當成防止同一台 Mac 還原舊資料庫的證明。

現有備份 Manifest v1 使用 Ed25519；Secure Enclave 僅支援 P-256。若決定讓 Secure Enclave 簽署 Manifest，必須另設具明確演算法識別的 Manifest v2，或採獨立 P-256 錨點簽章；不得把 Ed25519 私鑰假裝成 Secure Enclave 金鑰。

候選方案：
- Secure Enclave P-256 僅用於裝置綁定簽章。
- 另由受保護的 root helper 維護錨點檔與 Pending Journal。
- 此模式只保護 SQLite 回復者無法修改 root helper／錨點的情境；root/admin 仍可回復整個本機信任域，必須標示為 Limited，不得宣稱硬體單調防回復。

### Linux

TPM 2.0 NV index 可定義為：
- counter：8-octet counter，只能以 TPM2_NV_Increment 更新。
- extend：雜湊延伸索引，只能以 TPM2_NV_Extend 更新，行為類似 PCR。

TPM2-tools 文件提供 NV index 定義、讀取、increment 與 extend 的操作模型。正式產品不應透過拼接 shell 命令管理 TPM；需評估受支援的 TSS/ESAPI 原生介面、權限及安裝時 provisioning。

候選強模式：以 TPM NV extend index 保存不可回退的雜湊鏈頭。令 H0 = SHA-256(domain || deployment ID)，每次提交以 TPM2_NV_Extend 對上一個鏈頭及新 Manifest commitment 做延伸。受保護的錨點紀錄保存預期鏈頭、版本及目前 Manifest；啟動時必須與 TPM 實際讀值完全一致。

TPM 是否存在、是否啟用、NV 空間是否可配置、owner/platform hierarchy 授權及 TPM 清除政策均需實機驗證。不得假設所有 Linux 主機均有可用 TPM。

### Windows

Microsoft TPM Base Services (TBS) 提供 TPM 命令提交介面。Tbsi_Context_Create 可建立 TPM 2.0 context；沒有相容 TPM 時會回報 TBS_E_TPM_NOT_FOUND。

Tbsip_Submit_Command 用來提交 TPM command，但 TBS_SUCCESS 只代表 TBS 提交成功；TPM 本身仍可能在 response buffer 回報錯誤。因此必須分別驗證 TBS return code 及 TPM response code，不能只檢查 API 回傳值。

候選強模式與 Linux 相同，使用 TPM NV extend index；Windows 需透過受保護的 service/helper 持有 provisioning/auth 權限，避免一般 Controller／GUI 或 Runner 直接取得 TPM hierarchy authorization。Windows TBS command marshalling、權限、NV provisioning 與真實 TPM 測試仍未完成。

### OS 受保護檔案（跨平台有限模式）

由獨立 privileged helper 管理 root/SYSTEM 擁有的錨點目錄及 Journal；Controller service 只可透過受限 IPC 要求單調更新。必須有跨程序排他鎖、精確 CAS、原子檔案更新、fsync／目錄同步、ACL 與啟動讀回。

此方案可抵抗低權限帳號只回復 SQLite 的情境，但不是硬體單調計數器。能控制 root/Administrator 或系統備份的人仍可能同時回復錨點與資料庫。只能標示 Limited OS Protection。

### Remote Witness（遠端見證；操作員已核准採用）

操作員已明確選擇 AB 方案：Linux／Windows 在 TPM 2.0 NV Extend 完成實機驗證後才可標示 HardwareMonotonic；沒有可用 TPM 或未完成驗證的主機，改由獨立 Raspberry Pi 4B 提供 Remote Witness。Remote Witness 是獨立能力類別，不得標示為 HardwareMonotonic。

Pi 4B 必須提供獨立持久化、線性化 CAS、簽章與部署身分驗證、Pending journal、讀回驗證及 fail-closed 故障語意。網路中斷、逾時、重播、錨點不一致或結果不明時，Controller 必須停止授權相關操作並進入 Recovery Required；不得退回本機錨點或從 SQLite 自動重建。服務端備份及管理平面必須位於受保護的獨立信任域。

此為已核准的架構方向，不代表 Pi 4B 服務、持久化、部署安全或故障恢復已實作／驗證。協定與驗收條件另見 `docs/108-M02-REMOTE-WITNESS-PROTOCOL.md`。

## 3. TPM NV Extend 候選交易順序

TPM NV Extend 本身不是 Compare-and-Swap。必須由單一受保護 helper 序列化所有寫入，並在同一受控操作中先讀取目前鏈頭、比對預期 predecessor，再提交延伸命令及讀回驗證。

候選流程：
1. helper 取得跨程序排他鎖，讀取 TPM 鏈頭及目前受保護錨點。
2. 驗證舊 Manifest、SQLite 快照、下一版 Manifest 與狀態單調性。
3. 先寫入受保護 Pending Journal，包含舊鏈頭、新 Manifest commitment、資料庫狀態摘要。
4. 執行一次 TPM2_NV_Extend，並重新讀取 TPM 鏈頭。
5. 以獨立讀回的實際 SQLite 快照／備份位元組驗證資料。
6. 寫入並同步最終錨點紀錄，清除 Pending 僅可在所有讀回驗證成功後進行。
7. 任一階段失敗或回應不明，保留 Pending、拒絕 Controller 授權啟動，交由明確授權的人工復原程序處理。

這個順序仍需以實際 TPM、OS helper、檔案系統與斷電故障注入驗證。TPM NV index 缺失、被清除、授權失敗或鏈頭不一致時不得自動重新 provisioning。NV index 建立及初始錨點綁定必須是明確的安裝／操作員流程。

## 4. 建議能力分級（尚待核准）

| 能力 | 可提供的保證 | 不可宣稱 |
|---|---|---|
| HardwareMonotonic | 經驗證 TPM 2.0 NV Extend，能拒絕本機 DB／備份回復 | 抵抗 TPM 清除、整機管理員或硬體控制者 |
| OSProtectedLimited | 受保護 helper／錨點檔，可抵抗低權限 DB 回復 | 硬體單調、防 root/admin 回復 |
| RemoteWitness | 獨立遠端線性化錨點 | 離線可用 |
| RecoveryOnly | 不自動還原舊身分；需人工復原／重新配對 | 自動備份還原 |

不得因 TPM 不存在、被停用或初始化失敗而靜默降級至較弱模式。能力等級須顯示在 UI／診斷資料，並在初次建立錨點時由操作員明確選擇。錨點遺失或硬體更換時，進入 RecoveryOnly。

## 5. 建議決策與待核准事項

建議採能力分級，不要求所有平台假裝擁有相同硬體能力：
- Linux／Windows：只有 TPM 2.0 NV Extend 完成實機 provisioning、權限隔離、讀回及故障測試後，才提供 HardwareMonotonic。
- macOS：Secure Enclave 只作裝置綁定簽章；預設 RecoveryOnly。若操作員接受 root/admin 不在保護範圍，可另選 OSProtectedLimited。
- RemoteWitness 使用 Raspberry Pi 4B，作為沒有已驗證 TPM 2.0 NV Extend 時的獨立錨點；不得冒稱 HardwareMonotonic。

AB 架構方向已由操作員核准；本文件只記錄決策，不代表實作授權可繞過一般 Git／CI 驗收。Remote Witness 的正式協定、資料模型、故障語意與測試矩陣見 `docs/108-M02-REMOTE-WITNESS-PROTOCOL.md`。TPM HardwareMonotonic 仍須各平台實機驗證。

## 6. 參考文件

- Apple Secure Enclave: https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave
- Apple ThisDeviceOnly Keychain: https://developer.apple.com/documentation/security/ksecattraccessiblewhenunlockedthisdeviceonly
- Microsoft Tbsi_Context_Create: https://learn.microsoft.com/en-us/windows/win32/api/tbs/nf-tbs-tbsi_context_create
- Microsoft Tbsip_Submit_Command: https://learn.microsoft.com/en-us/windows/win32/api/tbs/nf-tbs-tbsip_submit_command
- tpm2-tools NV attributes: https://tpm2-tools.readthedocs.io/en/latest/man/common/nv-attrs/
- tpm2-tools NV Extend: https://tpm2-tools.readthedocs.io/en/stable/man/tpm2_nvextend.1/
- tpm2-tools NV Increment: https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_nvincrement.1/

## 7. 狀態與限制

R2F4A：簽章驗證測試已通過。
R2F4B：SQLite 身分狀態防倒退三平台測試已通過。
R2F4C：CAS／Pending 故障模型三平台測試已通過；尚無正式外部錨點後端。
R2F4D：實際 SQLite VACUUM INTO 快照、位元組雜湊、邏輯狀態綁定及中斷測試三平台通過；仍為 disposable fixture，不是正式備份／還原。
R2F4E：平台能力評估完成；操作員已核准 AB 方案（TPM NV Extend 經驗證才標示 HardwareMonotonic；其餘 Linux／Windows 可使用 Pi 4B Remote Witness）。Remote Witness 尚未實作或實機驗證。

P00 維持 NO-GO；PR #1 維持 Draft；無實際 TPM provisioning、系統 helper 安裝、Runner 派送、資料庫還原或實體主機修改。RustSec 嚴格稽核仍阻擋整體 CI。
