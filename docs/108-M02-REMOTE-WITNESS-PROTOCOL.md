# M02-R2F4G — Raspberry Pi 4B Remote Witness Protocol

狀態：DESIGN / OPERATOR-APPROVED ARCHITECTURE / IMPLEMENTATION IN PROGRESS；尚未部署或正式啟用。

操作員已核准 AB 方案：
- A：Linux／Windows 只有在 TPM 2.0 NV Extend 完成 provisioning、讀回、權限隔離及故障測試後，才可標示 `HardwareMonotonic`。
- B：沒有可用且已驗證 TPM 的主機，使用獨立 Raspberry Pi 4B 作為 `RemoteWitness`。
- RemoteWitness 是獨立能力等級，不等同 TPM，也不得顯示為 HardwareMonotonic。
- 不得靜默降級；Witness 不可達、結果不明或錨點不一致時 fail closed。

本文件定義協定與驗收邊界；不代表 Pi 4B 上已安裝服務、已配置憑證、已啟用網路服務或已完成實機測試。

## 1. 信任邊界與威脅模型

Pi 4B 是獨立信任域。Controller 主機的 SQLite、一般檔案、備份、系統管理員權限及本機時鐘都不能作為遠端錨點的權威來源。

本方案主要抵抗：攻擊者只回復／修改 Controller 本機 SQLite 或本機備份，試圖重新啟用已撤銷 Agent、舊 Session generation 或舊身分狀態。

不承諾抵抗：同時控制 Pi root／實體硬體、Pi 的可信儲存與備份、Controller 及其憑證；Pi 儲存媒體被完整回復至舊狀態；惡意韌體／核心；或可同時竄改兩個信任域的攻擊者。這些風險必須在部署說明中揭露。

Pi 的網路隔離、SSH 管理面、OS 更新、磁碟加密／實體保護、備份與復原程序均屬部署安全要求，不能由應用層簽章取代。

## 2. 身分與連線

1. 每個 Controller deployment 有不可混淆的隨機 deployment ID（至少 256-bit）。
2. 每台 Pi Witness 有獨立 Witness ID 與獨立服務端金鑰；不得共用 Agent、Controller、CA 或備份簽章私鑰。
3. Controller 與 Witness 使用雙向 TLS。Controller 憑證須綁定 deployment ID、角色及授權範圍；撤銷後立即拒絕新連線。
4. 應用層請求另有 canonical request encoding、request ID、nonce、operation、deployment ID、expected revision、expected commitment、candidate commitment 與期限欄位。
5. TLS 身分驗證與應用層授權都成功才可處理請求。不得只以來源 IP、DNS 名稱或一般 API token 作為身分。
6. 所有簽章訊息使用 domain separation、固定欄位順序、明確長度與版本；禁止以 JSON 原始序列化位元組作為簽章 canonical form。

## 3. Witness 持久化資料模型

每個 deployment 至少保存：

- deployment_id
- witness_id
- protocol_version
- current_revision
- current_commitment
- state：UNINITIALIZED、STABLE、PENDING、RECOVERY_REQUIRED
- pending_operation_id（nullable）
- pending_predecessor_revision／commitment（nullable）
- pending_candidate_revision／commitment（nullable）
- last_operation_id
- monotonic local audit sequence（只作稽核，不宣稱硬體單調）
- schema_version

唯一性限制：deployment_id 為主鍵；operation_id 在 deployment 範圍唯一。資料庫必須啟用可靠交易模式、受限檔案權限、單一寫入者鎖與啟動完整性檢查。多程序寫入必須由 DB transaction + compare-and-swap 保證線性化，不能只依賴應用層 mutex。

Pi 本機磁碟上的 SQLite 本身不是抗整機回復的硬體單調儲存。若攻擊者可回復 Pi 自身磁碟映像，RemoteWitness 的防回復保證也會失效；正式部署須以獨立且受保護的備份／管理信任域降低此風險，並明確揭露其邊界。

## 4. 協定操作

### 4.1 Provision

- 僅允許明確操作員流程建立 deployment anchor。
- 要求雙向 TLS、部署配對確認、deployment ID、初始 revision=1 與初始 commitment。
- 初始化採一次性 idempotency key；已存在的 deployment 不得被重新初始化或覆寫。
- Witness 將初始紀錄持久化並讀回，再回傳簽章收據。
- 不得提供「若找不到就自動初始化」的啟動行為。

### 4.2 Read

- 回傳 deployment ID、Witness ID、protocol version、revision、commitment、狀態與 Witness 簽章。Read 回應必須綁定本次 Controller 產生的新鮮隨機 challenge 及請求上下文；舊收據不能取代新鮮 Read 證據。
- Controller 驗證簽章、deployment／Witness 綁定、revision 合法性及狀態。
- PENDING 或 RECOVERY_REQUIRED 一律拒絕授權使用，不可只讀取 predecessor 或 candidate 就自行推斷成功。

### 4.3 Prepare（STABLE -> PENDING）

請求必須包含 operation_id、expected_revision、expected_commitment、candidate_revision、candidate_commitment 及 Controller 對候選 Manifest 的簽章證明。

Witness 在單一資料庫交易內執行：
1. 驗證 Controller 身分與 deployment 授權。
2. 要求目前狀態為 STABLE。
3. 要求 expected revision／commitment 與目前值完全相同。
4. 要求 candidate_revision = expected_revision + 1，且 candidate Manifest 的 predecessor 正是 expected_commitment。
5. 驗證 operation_id 未被使用。
6. 原子寫入 PENDING 與完整 predecessor/candidate 欄位。
7. Commit 後重新讀回並比對。
8. 產生簽章收據。

若交易提交結果不明，後續 Read 若看到 PENDING 必須維持拒絕；不得自動清除或重試其他 operation。

### 4.4 Commit（PENDING -> STABLE）

只有相同 operation_id、相同 predecessor 與相同 candidate commitment 可完成 Commit。Witness 必須驗證 Controller 在本機獨立讀回後簽發的 assertion（綁定精確 byte digest、logical state digest、大小及已簽章 Manifest）。這是經驗證身分的 Controller 聲明，而非 Witness 對 Controller 磁碟的遠端證明；Witness 無法獨立觀察該磁碟。Controller 仍須自行證明實際提交及讀回，再於單一交易中將 STABLE 指向 candidate revision／commitment、清除 pending 欄位、記錄 last_operation_id。

Commit 後重新讀回並比對，再回傳簽章收據。若 ACK 遺失，Controller 不可假設失敗或成功；必須重新 Read。若 Witness 為 STABLE candidate，仍需 Controller 端獨立驗證 candidate bytes/state；若仍為 PENDING，進入 Recovery Required。不得自動補送 Commit。

### 4.5 Abort

一般 API 不提供自動 Abort。PENDING 代表跨信任域交易結果不確定，僅能透過明確授權、具審核紀錄的人工 Recovery 流程處理。Abort 不得將舊 predecessor 直接恢復成可授權 STABLE 狀態。

## 5. 交易順序與故障語意

1. Controller 取得本機 exclusive writer lock。
2. 讀取並驗證目前 Witness STABLE anchor。
3. 產生一致性 SQLite snapshot，讀回 exact bytes，驗證 SQLite integrity、logical state digest、單調性與 Manifest 簽章。
4. 向 Witness Prepare，持久化 PENDING。
5. Witness 回傳已簽章 Prepare receipt；Controller 驗證並讀回 Witness 狀態。
6. Controller 以安全且可恢復的方式提交 candidate SQLite snapshot，執行必要 fsync／目錄同步，再重新開啟並讀回 exact bytes/state。
7. Controller 向 Witness Commit，提交 exact candidate commitment 與讀回證明。
8. Witness 持久化 STABLE candidate、讀回並簽章回覆。
9. Controller 再次 Read Witness，驗證穩定狀態與 candidate 完全相符，才允許後續身分授權。

任一階段逾時、連線中斷、簽章錯誤、讀回不符、資料庫提交結果不明或程序中止：本次操作失敗，服務進入 Recovery Required；不得自動重試、回滾 Witness、清除 Pending、重新配對或從 SQLite 重建錨點。

## 6. 重播、並行與一致性

- CAS 以 deployment_id + expected_revision + expected_commitment 為條件。
- 每個 operation_id 只能對應唯一候選 revision／commitment。
- 已接受的 operation_id 永久保留；重複寫入請求一律不得重新套用。現階段直接拒絕，結果不明時只允許新鮮唯讀查詢與人工 Recovery。尚未實作既有結果的簽章查詢 API。
- 不同 operation_id 的競爭 Prepare 必須最多一個成功。
- 所有時間戳只供稽核，不作為防重播或單調性依據。
- Controller 端不得信任快取的 Witness 狀態作為授權依據；啟動與每次錨點轉換後都必須向 Witness 驗證。
- Witness 無法連線時不得使用離線快取狀態授權 Agent。

## 7. 能力分類與 UI

| Capability | 條件 | 顯示與限制 |
|---|---|---|
| HardwareMonotonic | TPM 2.0 NV Extend 已完成實機驗證 | 僅限已驗證 TPM 後端 |
| RemoteWitness | 獨立 Pi 4B 完成配對、持久化 CAS、故障測試與安全部署 | 顯示 Witness ID、連線狀態與最後驗證時間 |
| OSProtectedLimited | 受保護 OS helper／錨點檔 | 明確標示不抵抗 root/admin 整機回復 |
| RecoveryOnly | 錨點缺失、重設、不一致、Pending 未解決或 Witness 不可用 | 禁止相關授權操作 |

不得將 RemoteWitness 映射成 HardwareMonotonic。不得在 RemoteWitness 失效時自動切換 OSProtectedLimited 或本機記憶體錨點。

## 8. 最低驗收矩陣（尚未執行）

- 首次 provision、重複 provision、錯誤 deployment ID。
- mTLS 缺憑證、錯誤角色、撤銷憑證、跨 deployment 存取。
- 正常 Prepare／Commit，所有回應簽章及獨立讀回。
- 兩個並行 Prepare：唯一一個成功。
- 重複 operation_id 同 payload／不同 payload。
- 舊 expected revision、錯誤 predecessor、revision overflow。
- Prepare 前後斷電、DB commit 前後斷電、ACK 遺失、Commit 前後斷電。
- Witness PENDING restart：拒絕授權且不自動清除。
- Witness 資料庫損毀、磁碟滿、唯讀檔案系統、fsync 錯誤。
- Controller DB 回復舊版但 Witness 不回復：拒絕。
- Witness 不可達、TLS 中斷、逾時：拒絕，不使用快取授權。
- Pi 自身磁碟映像回復：必須明確展示 RemoteWitness 信任邊界，不得宣稱仍具防回復保證。
- 長時間 soak、重開機、實體 Pi 4B 儲存媒體測試。

## 9. 實作分解

- M02-R2F4G：協定與威脅模型文件（本文件）。
- M02-R2F4H：Witness storage schema、transaction/CAS 核心與離線單元測試。
- M02-R2F4I：mTLS 身分、deployment 配對與簽章收據。
- M02-R2F4J：Controller client、Prepare/Commit 流程與 Recovery Required gate。
- M02-R2F4K：Pi 4B 部署、權限、服務管理與備份策略。
- M02-R2F4L：實機故障注入、重啟、競爭與長時間測試。
- M02-R2F4M：Linux／Windows TPM 與 RemoteWitness capability selection 整合。

各階段均需獨立任務編號、Commit、必要 CI 與驗收證據。文件完成不代表任何後續階段完成。

## 10. 非目標

本階段不實作自動 failover、多 Witness quorum、跨 Pi HA、雲端 Witness、離線寫入佇列、遠端自動修復或自動重新配對。這些會擴大一致性與信任模型，需另行設計及核准。

## 11. R2F4I implementation tracking

R01 adds a disposable SQLite schema-v3 per-deployment Controller ACL persistence foundation in the Witness store. The anchor Provision transaction creates a revision-zero ACL sentinel; signed REGISTER/REVOKE operations advance a CAS revision and retain revoked tombstones plus operation history. Exact certificate DER SHA-256, Controller ID, independent transaction-signing public key and permission bits are persisted. Missing ACL sentinel, malformed history or mismatched schema is fail-closed; no automatic migration or repair.

R01 does not yet authenticate a TLS connection against these ACL rows. The online path still uses the earlier pinned-key fixture methods. R02 must derive the principal only from server-side verified TLS ConnectionState, compare the exact leaf certificate fingerprint and URI SAN to the persisted row, then enforce the stored transaction key and permissions within the same SQLite transaction as Stage/Finalize. Until then this is persistence groundwork only, not a deployed mTLS service or admission authority.

The SQLite ACL history is not hardware monotonic and cannot resist full Pi disk-image rollback. This remains explicitly outside the RemoteWitness guarantee when Pi storage and its independent backup/management trust domain are both compromised.


## R02 implementation addendum — Controller certificate identity

The implemented canonical URI SAN is spiffe://<trust-domain>/deployments/<deployment-id-hex>/controllers/<controller-id-hex>, with lowercase 64-character hexadecimal IDs and a lowercase DNS trust domain. The exact URI SAN is operator-signed and persisted in the per-deployment ACL; it is not accepted from the transition request.

The Witness derives identity from the live server-side TLS connection, requires a full verified TLS 1.3 client-auth handshake, rejects session resumption, checks the leaf certificate validity window on each operation, and matches both the exact leaf DER SHA-256 and exact URI SAN to the ACTIVE ACL row. If the TLS certificate uses Ed25519, its public key must not equal the operator, Controller transaction or Witness signing key. The per-deployment transaction key and operation-specific permission are checked in the same SQLite write transaction as Prepare/Finalize. REGISTER/REVOKE take the same writer reservation, so revocation is ordered against anchor mutation.

This is implemented at the in-process transition boundary and integration-tested with real TLS handshakes. Authenticated standalone Read, a production listener, enrollment service, Pi 4B installation and physical failure testing remain outstanding.

R03 also restores the complete SQLite anchor readback helper after CI #248 identified a truncated source line, and tests TLS certificate key reuse against the operator and Witness roles.