# P00 首次真實 Intel macOS x64 Job — Go / No-Go

目前結論：NO-GO（真實 Job）；本機 Readiness 與合成端到端已驗證，不等同正式執行。

## 已有實機證據

- Intel Mac 專用 cifleet UID 502/GID 20，root Supervisor sentinel 存取隔離四項通過。
- 固定 Runner 2.338.2 x64 官方 archive 驗證與 Listener SHA256 比對通過。
- 實機 Readiness 五項 true，live_launch_enabled=false。
- 已有 private sandbox idle JIT lifecycle、session/long-poll 等先前驗收；不可當作真實 Job。
- 保留原安裝、stage、archive、證據。詳見 06-P00-RESULTS.md。

## 最小首次 Job 的條件

| 關卡 | 現況 | 必要驗收 |
|---|---|---|
| Repo / workflow | 固定 private non-fork sandbox | 確認唯一 installation scope、immutable workflow commit、單一 reviewed job、無外部 PR |
| App 權限 | Actions Read，尚未批准 Actions Write | 使用者明確批准 sandbox-only Actions Write 並重新核對 scope；不擴大 repo |
| 本機環境 | UID isolation / selected Listener 通過 | 整包檔案與 ACL/祖先安全；正式執行前重新驗證當下狀態，不重複歷史測試 |
| Controller / Supervisor | 內部 lifecycle 整合，未公開 live entry | 固定 root-controlled entry、protected approval source、binary pin、exact command/pipe；現有舊版不含新 gate |
| 工作生命週期 | SDK mock events + 合成子程序 | 真實 queue/no-message/timeout/refresh 行為，單 job 終止、REST evidence、憑證不外洩 |
| 清理 | offline ReviewCandidate | 可驗證遠端 owner/runner/set、程序樹終止、確認 idle/offline；先 review 再另行批准刪除 |
| 路由 / 平台 | 尚未完整驗證 | variables、mac local + Linux/Windows hosted、其餘 native 平台，依 P00 規格記錄 Go/No-Go |

## 受控執行次序（未開放，非可執行命令）

1. 完成正式入口與固定 root supervisor command、完整套件安全及操作批准來源；先離線驗證。
2. 提供版本化 Supervisor 更新方案與預期 SHA；使用者明確批准後才安裝，不覆寫或移除證據。
3. 確認 sandbox workflow commit、scope 與一次性操作授權；Actions Write 另行批准。
4. 以固定 stage 建立單一 durable reservation；token bundle → create → session → dispatch → acquire → JIT → exact post-admission approval → launch → 並行事件 → REST terminal receipt。
5. 任一未知結果保留 reservation/資源，不重跑、不強制 kill、不自動刪除；無完整清理證據就人工審查。
6. 實機單 Job 完成後再審查清理，後續完成 routing、variables、平台驗證及 P00 決策。

不需要常駐 root broker、sudoers 放寬或企業級元件。現有內部 synthetic lifecycle 不是 live CLI；不會發行真實 token 或啟動官方 Runner。一般「繼續」不等同上述高風險操作批准。

CI #73 已通過；本輪共用 wire、durable approval publication 及內部 root command/invocation 待 CI，仍未連接 live CLI。正式 operator approval input、全包與 ACL、安全 launch-time pipe 及真實 API 未驗，NO-GO 不變。

CI #74 已通過；完整 regular-file/directory manifest 與 protected path ACL observation 已實作，待 CI 與 Intel 實際 -full-package 驗收。遇未知 archive entry 或額外檔案保留現場、停止，不修改以強迫通過。此不證明 launch-time TOCTOU 或全 host effective ACL，NO-GO 不變。

CI #75 三平台通過；Intel 實機 protected_acl_verified=true，完整 manifest 拒絕（尚未比對 tree，原因未知），原 archive/Listener pin 仍 true。新增安全診斷待 CI。不得把 ACL 通過解讀為整包通過，不重裝或刪除檔案，NO-GO 不變。

CI #76 三平台通過；實機診斷確認 entry 5896 是 tar symbolic link。已加入 pinned relative symbolic link 檢查，待 CI 與實際全包驗收；不表示正式 launch-time containment，NO-GO 不變。

CI #77 三平台通過；Intel 實機 full manifest 11547 entries 通過，原五項與 protected ACL true，tree 尚未驗收（generic failure，亦可能為最後 evidence-slot check）。新增 fixed reason/sorted manifest index diagnostics，未放寬驗證；_diag 可能由 prepare --version 產生但未確認，僅分類不讀內容。保留現有 stage，不擅自刪除或變更權限，NO-GO。

CI #78 三平台通過；Intel 實機已確認拒絕 unexpected top-level _diag，manifest 11547 項、原五項與 protected ACL true。依固定官方 v2.338.2 Listener/HostContext/HostTraceListener 原始碼，新增僅限 _diag 的 bounded metadata-only preparation log 例外（0700/owner/Runner UTC log name/regular/nlink1/nonexec/no group-world write/16 files/64MiB aggregate/recheck），不讀 log body，不豁免其他額外檔案。待 CI/實機；不代表 log provenance 或 TOCTOU proof，NO-GO。

CI #79 三平台通過；Intel 實機 package_tree_verified=true、manifest=11547、原五項與 protected ACL true、exit 0、live_launch_enabled=false。完整 pinned package/ACL observation 已驗，不重測未變項目；非 TOCTOU/完整 effective ACL 或 log provenance proof。內部 invocation 改用 bounded nonblocking inherited FD0 reader，10 re-exec synthetic cases 待 CI。正式 operator entry、launch-time immutable fence、新版 Supervisor 安裝審查與 Intel pipe 實機、Actions Write、真實 dispatch/queue/containment/cleanup 尚未完成，NO-GO。

CI #80 三平台通過，Unix 各10 inherited FD0 re-exec cases。新增 root-only protected sealed payload snapshot（pinned bytes、exclusive stage.payload、0444/0555、links-last、strict final tree、no extras），待 CI。官方 Runner JIT 在 Runner root 寫入設定及憑證，需 writable runtime；目前 snapshot 在 root-private evidence parent，刻意不可直接執行，尚未整合 live entry 或解決 mutable runtime TOCTOU。下一步確認 runtime/immutable payload 可行邊界與 effective ACL，不允許為通過而放寬 root 保護。NO-GO。


CI #81 三平台及原始 logs 已核對；Unix 各 11 sealed payload、host guard、10 FD0、39 orchestration 通過。新增 pinned archive 與已知 runtime 頂層命名空間衝突防線，待 CI；不是 JIT allowlist 或 TOCTOU 解決。下一步 credential-free layout probe，先研究 root-owned 不可寫根目錄與預建 runtime，再視必要性審查 sticky/ACL 模型；真實 UID 負面測試與官方 version smoke 必須通過。保留 private evidence 與原安裝，不啟動或派送，NO-GO。


CI #82 三平台與原始 logs 通過，Unix 各 17 namespace + 3 pre-reservation collision + 11 sealed cases。固定上游確認 Ephemeral 完成會刪除本機 config，0550 根目錄即使預建 config 仍無法 create/delete。新增 root-only synthetic POSIX probe，在隔離 Linux 開發容器實測 0550/01770 各符合預期；sticky root 允許 config create/delete 但也允許額外 root entries，不能視為完整 launch fence。無真實 UID/ACL、Intel/macOS 驗收、安裝或權限變更。先完成 runtime path/self-update 審查及實機 probe 設計；NO-GO。


CI #83 三平台及 logs 通過；Python POSIX probe 未由 CI 執行，先前 Linux probe 執行證據尚待獨立重現，不計正式驗收。新增獨立離線 JIT layout candidate（19 synthetic cases 本地 Linux Go race test pass，完整 CI 待確認），保守三檔假設、固定 _work、Ephemeral/DisableUpdate=true、拒絕路徑與重複 key。真實服務 schema 未確認，非完整 credential/settings 檢查；官方 refresh 分支仍呼叫 updater，不得以 DisableUpdate 單獨宣稱安全。未接入 live/idle 路徑。NO-GO。


CI #84 三平台 raw logs 各19 JIT layout cases 通過。已於獨立 Linux 容器重現原 Python probe（exact blob、exit 0、無旗標 exit 2），並擴充 top-level payload write/delete/replace、externals rename、非預期 symlink/versioned update directory 與完整性複核，兩種 mode 本地測試符合預期。01770 仍容許未知 symlink 及 update directory，不是 launch fence。既有 Hosted Ubuntu CI 僅 main push 加入 synthetic probe，待 CI；無實機變更，macOS effective ACL、正式 JIT schema、update/containment 仍未驗，NO-GO。


CI #85 三平台及原始 logs 通過，Ubuntu synthetic probe 兩 mode expected_observation / payload_intact=true，缺旗標拒絕。新增 Hosted macos-15 Darwin ACL 合成測試：0700 root + named-user list/search、預建 config per-file delete ACE，另比較 add_file；不授予 delete_child/add_subdirectory 或 staff 寫權限。分開記錄 config lifecycle、未知 root entry 與 baseline protection，CI pending。非真實 UID502/Intel 驗收，未開放 live，NO-GO。


CI #86 Ubuntu/Windows success，macOS 15 Darwin ACL probe generic setup/execution failure（exit 1），無 policy result JSON，不可判定 ACL 是否可行。新增固定 phase/exception class/errno/returncode/allowlisted reason 診斷，未放寬任何權限或驗收條件，待 CI。NO-GO。


CI #87 macOS actor_child returncode=2，Ubuntu/Windows success；尚未區分 UID/GID 與 supplementary groups。依 Python Darwin getgroups 文件，僅合成 daemon/_www 允許固定 primary GID 1/70 及 named everyone/localaccounts，其他群組拒絕，保留 real/effective 身分核對，新增細分原因與 bounded numeric group IDs。待 CI，不修改正式 Runner 權限，NO-GO。


CI #88 macOS actor_child 明確 fixture_group_policy_denied，GID 100/701，Ubuntu/Windows success；尚無 ACL 結果。合成 Hosted 測試要求 expected group name+GID 同時匹配（12/61/100/701），不授予 group ACL，不放寬正式 Runner 身分；外部帳號讀取測試移至 actor 刪除前，避免檔案不存在造成假通過。待 CI，NO-GO。


CI #89 三平台 raw logs 通過，Darwin precreated_only 可寫/刪除既有 config 且禁止新增 root entries；file_create 可新增但不可刪除新檔且允許任意 file/symlink。兩者 payload intact、outsider denied、general config lifecycle 未通過。選擇不授予 root create 的 one-shot 三個合成 placeholder 候選，逐檔 write/read/delete/recreate denial、_diag/_work、exact root set 與 root 複核，待 CI；不是正式 JIT schema 或 Runner 驗收。NO-GO。


One-shot Hosted CI https://github.com/jason22432150/ci-fleet-spec/actions/runs/46924666589 三平台 raw logs success；三 placeholder write/read/delete、recreate denied、exact root/absence/payload intact 全通過。固定官方 v2.338.2 JIT 直接寫入，但 ConfigurationStore Save* 先 delete 再 create；refresh updater 先在 _work/_update 下載解壓，後建立 bin/externals.version，生成/執行 work script。新增合成 staging write / inert work script execution 正面觀測及 versioned root/migrated/flag create 拒絕測試，待 CI；即使綠燈也非 updater containment 或完整 config lifecycle，NO-GO。


Run 46926821320 Ubuntu/Windows success、Darwin update boundary 失敗：原 one-shot/整包/root deny/staging write 均符合預期，僅 work script false。發現 nested raw CHILD newline bug，本地 Linux /bin/sh 重現 old stdout synthetic-markern、new synthetic-marker（皆 exit 0）；改 chr(10) 及固定 status 分類，保留 exact marker/ACL 驗收，不以失敗當作執行隔離成功。待 CI，NO-GO。


Run 46928397266 三平台原始 logs 通過，Darwin update root denied/staging writable/work script matched 皆 true；不是 update containment。依固定官方 v2.338.2 return codes 0-7 新增 direct-child exit disposition，保留自然 Wait/原 wire、不經 run.sh、不 retry/restart，exclusive bound local sidecar 碰撞拒絕；新 reexec / collision 測試待 CI。非 terminal receipt 或 descendant proof，NO-GO。


Run 46929442770 三平台 exit disposition raw logs success（各9、Darwin bound-child 5）。新增 Unix reexec 合成 process group 測試：直接 parent 自然退出後，原群組 descendant / 獨立 session descendant 仍可透過受控 pipe 確認存活；僅 signal 0 查詢 fixture 自有群組，不實際送訊號或自動清理。預期群組存在與不存在皆可能伴隨存活 descendant，待 CI；非 containment proof，NO-GO。


Run 46930361432 三平台 raw logs 通過，macOS/Linux parent_group 與 parent_session 各兩情境證明直接退出及原 PGID 消失不足以證明 descendant absence。僅 native SDK cleanup review 收緊：原 offline ReviewCandidate 改 Quarantine、有效 active Retain 維持、未知 decision 拒絕，不新增 caller boolean、journal mutation 或遠端刪除。terminal receipt 不變，新增5 policy cases 與 vertical regression，待 CI。獨立 containment 尚未建立，NO-GO。


Run 46931342589 三平台 raw logs 通過，Unix 各5 native cleanup cases/vertical success/failed job。新增 test-only bounded numeric UID snapshot（PID/effective UID/real UID、5秒/1MiB、嚴格 parser），12 parser cases（容許 kernel PID 0，不作 user process match）；既有兩種 descendant fixture 驗證 UID snapshot 能辨識已知存活子程序，即使原 PGID 消失。無實際 cifleet scan、raw output、kill、清理或 production integration，待 CI。snapshot absence 非 containment；quarantine 不變，NO-GO。


Run 46932382870 三平台 raw logs 通過，Unix 各12 parser/2 descendant tests。抽出內部 Unix UID diagnostic module，1MiB/16384 rows、PID range、private bounded buffer；nonroot UID real/effective/union count + snapshot_only；零筆仍非 containment。未接正式 CLI/cleanup/實機 UID502，待 CI，NO-GO。


Run 46932993164 三平台 raw logs success，Unix 各14 parser + summary + 2 descendant。新增固定唯讀 Supervisor -observe-native-uid（既有 Darwin amd64 root/installed/evidence root gate；cifleet lookup 前後一致、count schema），不接受自訂 UID/PID/command/path、不寫檔、不接 live launch/cleanup。新增 contract/current-process/host/identity regression；待 CI，尚未安裝或掃描實機。零筆非 containment，NO-GO。


Run 46933485598 三平台 raw logs 通過，Dedicated UID host/identity、Unix contract/current-process 驗證完成。新增離線 private <stage>.runtime 候選：精確 pinned archive + sealed payload + 三空0600 config、兩空0700 work/diag、指定非root UID/GID，root 私有0700，完整 manifest/placeholder final check。仍在私有 evidence ancestor，不授予 ACL、不接 live CLI；合成測試待 CI，正式 distinct UID/effective ACL/containment 未證實。NO-GO。


Run 46933979332 三平台 raw logs success，Unix 各9 runtime candidate + sealed/namespace regressions。新增既有 Hosted macOS main-push root opt-in Go fixture，實際 materializeSealedRunnerLayout 小型 pinned 合成 archive、root payload/daemon placeholders、_www outsider，UID/GID與正向讀寫控制後驗證 private root/payload/config/work access denied，root 重新檢查完整 tree。僅臨時目錄、無 ACL 開放/實機安裝/JIT；待 CI，NO-GO。


Commit 1166951 check suite 126928130424 failure / zero check runs；上一輪字串替換錯誤將 anchored regex 後的 workflow suffix 重複插入。依上一綠燈版本重建、literal insertion，PyYAML/10 steps/3 matrix/bash -n 通過，blob hash 一致。原 fixture 未改，尚待 CI，NO-GO。


Run 46934865649 三平台 raw logs 通過，macOS root opt-in distinct UID 私有 access denial/actor/outsider 成功。擴充既有 Go 合成 fixture：限定 daemon named ACL（root/三 config，再公開單 slot parent），outsider 先拒絕、actor ancestor list/payload/link read/inert script、config write/read/reset、work/diag；root namespace/修改/rename/link 禁止，再驗證完整 tree；三 config delete/recreate denial、consumed root/bin及 payload 複核。僅合成 fixture，待 CI，無 production ACL grant/Runner/JIT/實機，NO-GO。


Run 47004100428 三平台 raw logs success；macOS root fixture 五個 access subtests，Go ACL/one-shot config delete true，actual runner/live false。抽出 Darwin ACL helper，固定身份/獨立單 slot root parent/manifest/no existing ACL，bounded ls 精確 ACE 權限檢查，parent 最後 grant；僅 daemon /private/tmp 合成 fixture，拒絕 replay/shared evidence，16 parser cases + host guards，待 CI。未證實實際 ls 格式或正式 namespace/containment，NO-GO。


Run 47007277197 三平台 raw logs success，16 ACL parser、host guard、5 root fixture cases。新增獨立固定 p00/runtime/<stage>/job-runner 私有保留，operator-provisioned root 0755、Darwin amd64 root/cifleet/ancestor no-ACL guard、stage 0700 exclusive，重用 pinned archive/full candidate；失敗保留，未建立/改動實機 parent、未授 ACL、未接 CLI，7 Unix synthetic cases + Darwin guard 待 CI。NO-GO。


Run 47009203772 三平台 raw logs success，Unix 各7 namespace cases、Darwin guard/既有 root ACL fixture。將 Hosted root fixture 接到實際 reserveNativeRuntimeNamespace 兩個 stage，獨立 evidence sentinel；ACL helper 限定 opt-in daemon/fresh tmp runtime/stage/job-runner，僅 selected slot/child/config grant。兩帳號拒絕未公開 sibling/evidence 存取及 rename，root 最終檢查 sibling manifest/ACL/evidence。已公開的同 UID slots 仍可能互通；非完整 containment。待 CI，未授正式 ACL，NO-GO。


Run 47011059519 三平台 raw logs success，root fixture namespace_acl_scope/private_sibling/evidence_unchanged true。新增 private evidence 固定 P00-wide publication exclusive mkdir + synced record（stage/listener digest/UID/GID），在 hosted-only ACL helper 任何 grant 前保留；partial/replay/second stage/different UID/consumed config 均不可自動 release。10 Unix cases 含競爭，Hosted second-stage denial 前後及 record check 待 CI。非 durable process containment、非可重用 lease；無 production grant/cleanup，NO-GO。


Run 47012167538 三平台 raw logs success，Unix 各10 publication cases + root single_publication_fence=true/auto release=false。將既有 ValidateNativeJITLayout 接到 internal approved FD0 及兩 native command builders、legacy intent 前；8 inherited FD0 reexec cases + Darwin contract。仍僅 candidate schema，不開 live CLI、不取實際 JIT、不啟動 Runner；mutable legacy path 尚須替換，DisableUpdate 非 containment。待 CI，NO-GO。


Run 47013367238 三平台 raw logs success，19 JIT layout/Unix 各8 FD0/Darwin 15 isolated command。新增 read-only published runtime prelaunch verifier：固定 Darwin Intel root、pinned archive、binding digest/UID/GID、private reservation canonical readback、exact ACL/full manifest 前後驗證；Hosted fresh/未公開 sibling/已消耗 slot check，13 Unix record cases 待 CI。無 ACL grant/live CLI/實機；非 TOCTOU 或 containment，full archive ACL scan 效能待驗證，NO-GO。


Run 47015331550 三平台 raw logs success，Unix 各13 publication verifier cases、macOS published prelaunch observation true。空 ACL manifest 檢查改64 paths/batch、bounded ls numeric long -d -e、精確 path inventory/ACE rejection；具名 ACL 個別檢查、完整 tree 不變。17 parser cases + macOS 138 nonlinks multi-batch/late ACE denial 待 CI，11547 nonlinks 理論181 commands，非實測效能。無 production grant/live launch，NO-GO。


Run 47016316654 三平台 raw logs success，17 ACL batch parser/138 nonlinks filesystem 0.17s（整個合成測試）/root regression。新增未接 CLI/未呼叫的 Darwin production-shaped publication adapter，固定 installed supervisor/Intel root/cifleet/ancestor、protected exact approval record + caller independently verified digest/explicit consent、single real stage、zero UID snapshot negative gate、pinned archive/shared one-shot grant，reserve 前與 parent grant 前重驗、grant 後 published verifier。11 approval cases/single-stage/host guard/hosted regression 待 CI。非 containment 或 launch permit；失敗保留，不自動 rollback/cleanup，無實機修改，NO-GO。


Run 47018659476 三平台 raw logs success，11 approval/single-stage/production guard/root fixture。統一 canonical launch wire 到 protected runtime stage，SDK legacy stage 僅 preparation evidence；Darwin builder 拒 legacy path；兩個舊 internal live adapters 固定拒絕，SDK installed root Start gate 關閉，保留 synthetic/credential-free preparation。不得混用新舊版本；仍須完成實際 protected runtime/approval/effective-access/containment 接合。未開 CLI/實機/remote，待 CI，NO-GO。


Run 47020719833 三平台 raw logs success，protected wire/legacy deny/SDK command/root guard/Hosted regression。新增固定唯讀 -inspect-native-runtime（Intel installed supervisor/固定 runtime，ancestor ACL/empty namespace/absence reservation/UID aggregate，無 ready permit/寫入/授 ACL/live），9 Darwin empty cases + host guard 待 CI。docs/08-P00-NATIVE-BOUNDARY.md 明列原 R08 trusted Native residual-risk one-job vs disposable isolation，尚未選擇或放寬 live gate。實機未執行；strict empty ancestor ACL 可能拒絕正常 macOS，禁止為通過而移除系統 ACL。NO-GO。


Run 47021901819 三平台 raw logs success，9 empty-directory cases/host guard/root regression。新增獨立固定 diagnostics-v1/p00-runtime-inspect 唯讀無參數 command，Intel root/0700/ACL guard，共用 observation 但不放寬 Supervisor trust。9 metadata cases、host/command guards 待 CI。docs/09-P00-DIAGNOSTIC-INSTALL.md 說明獨立 native build/不覆寫/另行批准；未安裝或執行實機，strict ancestor ACL 可能阻擋，不移除系統 ACL，NO-GO。


Run 47031469829 三平台 raw logs success。Intel 操作者回報獨立診斷編譯/安裝 SHA256 e53940c6ef42131da2947ce621c6aa0672a34bb030977baeefcdeb4b12a223af，exit0，現有祖先/Evidence/Supervisor ACL、identity、publication absent true，UID snapshot 0，runtime absent，live false。新增獨立 runtime-probe-v1 official package/ACL/--version probe（diagnostics-v2），只使用 fixture reservation，實際 cifleet、pinned stdin、post-version manifest + bounded diag 例外（strict prelaunch 不變），無 JIT/實機執行/cleanup；需另行批准，CI pending，NO-GO。


## Intel runtime probe stopped before publication (2026-12-03)
Run 47041445525 at 46296a635588d43301d3e20b08cb463d7f5c4719: macOS 15 ARM64 144030497917, Ubuntu 144030497680, Windows 144030498103 success, host guard/hosted fixture and module verification observed in raw logs. Operator reported clean native Go1.27.4 darwin/amd64 CGO=1 build and separately approved diagnostics-v2 installation, matching binary SHA256 41fde333bc326aa8871a6ec29ef88edb702f96f1ef56b8136705784c86ac241d. Actual probe exit1 at fixture_acl, archive verified, manifest 11547, Listener SHA pin matched, private_runtime_verified=true; fixture_acl/effective_access/version/post_version/UID-after all false, live false. Read-only follow-up: root-owned base/namespace 0755, evidence/stage/root 0700, three empty cifleet:staff 0600 config placeholders, work/diag 0700, sampled payload sealed; no publication slot or named ACL on inspected entries. UID502/GID20 matched eight processes at follow-up. This is not proof of the earlier failure cause; pre-reservation tree/ACL scan and guard remain candidates. Retain fixture and installed diagnostic; no rerun, ACL repair, termination, cleanup or gate relaxation. New fixed ACL failure phases and guard reason fields distinguish pre-reservation/ACL/identity/UID refusal without raw subprocess output. Hosted synthetic denied-guard test verifies no reservation/ACL change before normal positive path; CI pending. No new install or actual Runner execution. NO-GO.


CI #116 run 47072303309 三平台 raw logs success；guard failure/hosted denial 明確未 reservation/ACL。新增獨立 diagnostics-v3/p00-runtime-review，固定 retained runtime-probe-v1 + pinned archive stdin，唯讀 UID/production/fence/祖先與 shared private tree/ACL preflight；非零 UID 不阻止唯讀，但不能授權任何 mutation。拒絕已公開/不可信祖先，無 repair/Runner/cleanup。Hosted regression、host/command guard 待 CI；未安裝實機，原失敗原因未確認，NO-GO。


CI #117 run 47075369745 三平台 raw logs success；Intel diagnostics-v3 經批准獨立安裝（root:wheel0700、7720064 bytes、SHA256 02d46695d611bcaee78ad01ec825ea43ffa69ae7510559ae1af415a0ce669fe7），retained review exit0/complete，identity/archive/11547 manifest/private preflight true，production namespace/publication 與 fixture reservation absent true，UID matching/real/effective 8/8/8 snapshot only，live false。UID 非零是目前 publication guard 阻礙，非原始失敗根因證明。下一步只讀 PID/PPID/UID/RUID/executable basename，無 args/env/secret；禁止終止、登出、修改帳號/ACL、重用或刪除 fixture。未執行 --version，保留全部診斷工具及 Supervisor，NO-GO。


## CI #118 and dedicated UID inventory; fixed independent second fixture
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47077718842 at d5516533f5703491f00c04664d11c045f450019f: macOS 15 ARM64 144153214913, Windows 144153215373, Ubuntu 144153215374 success. Raw logs confirm retained private preflight and publication guard denial; no Go FAIL/SKIP, all modules verified. Operator read-only process snapshot: eight PID/PPID/RUID/EUID/name rows, all PPID1 and RUID/EUID502: 7337 distnoted, 7338 mdbulkimport, 7339 cfprefsd, 7340 pkd, 7341 lsd, 7342 secd, 7343 containermanagerd, 7344 trustd. Names consistent with Apple per-user services, not independently verified executable identity or proof of historical failure, no Runner name observed. macOS launchctl(1) distinguishes user domain (may exist without login) and gui login domain; do not treat PPID1 as proof of GUI login or whitelist names. Reference https://manp.gs/mac/1/launchctl and https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html . Next operator review user/gui domain query status, login count and protected-system executable path classification only, no signals, bootout, reboot or account changes authorized. The current UID nonzero guard is unchanged. Prepare fixed separately installed cmd/p00-runtime-probe-v2 (diagnostics-v4), exclusive runtime-probe-v2/p00-job-stage.Probe002, shared pinned version probe; old v1 remains private and its fence absent (verify trusted ancestors, single stage, root ACL, exact preflight before fresh reservation and recheck old boundary on each guard). Distinct executable identity/path, no arbitrary scope or replay; guard UID aggregate recorded when available. No new host changes, no install, no actual Runner or live job. New CI pending, no local test claimed. A zero UID observation is required at every existing guard and is not containment. If Apple services recur during effective access/version, fail closed and retain second fixture; do not repeatedly create fixtures or bypass gate. NO-GO.


## CI #119 verified; operator-approved diagnostic-only same-UID policy (2026-12-03)
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47081346638 at 58ec1dc0f6e3e159517ad88693eedfe43d1ff7a7: Windows 144165812283, Ubuntu 144165812746, macOS 15 ARM64 144165813113 success. Raw logs confirm fixed probe scope/host/argument guards and hosted private preflight/publication guard denial; no Go FAIL/SKIP, all modules verified. Operator reported console UID501, cifleet UID502/GID20, zero who login sessions, user/502 reachable, gui/502 unavailable or unverified, nine matching processes (previous eight plus contactsd PID8849); seven executable paths classified system-path and distnoted/cfprefsd unverified-path. Not independent executable authentication, containment or proof of earlier failure. User explicitly chose A for the isolated credential-free Runtime Version Probe only and accepted same-UID interference residual risk; explicitly prohibited live Job. This is NOT consent to live Native boundary revision, production publication, JIT, account/service changes, cleanup or replacement. New fixed diagnostics-v4/p00-runtime-probe-v2 requires exact local --accept-same-uid-diagnostic-risk argument; separately approved install and fresh fixture execution still required. Only v2 after opt-in accepts valid nonzero numeric observations; failed/invalid snapshots, identity, production absence, retained v1 boundary, exclusive fresh scope, pinned tree, ACL and existing checks remain fail-closed. No process-name allowlist, no process signals beyond existing bounded own-child behavior, no reuse or release. Before/last guard/after numeric observations and sticky nonzero flag report actual counts; uid_snapshot_zero_after derived from the actual final snapshot, containment_verified=false and live_launch_enabled=false. Strict v1 and production PublishNativeRuntimeCandidate zero gate unchanged; no live CLI or Job launch changes. Added policy, consent, before/after and command guard regression tests. New CI pending; no local Go tests or Intel execution claimed. If diagnostic succeeds it does not authorize launch/cleanup, nor prove that the same UID cannot interfere with writable fixture files/processes. Retain all fixtures/tools. NO-GO.


## Intel Runtime Probe V2 — actual ACL/access success; version blocked (2026-12-03)
CI #120 run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47084730479 at 6c0881cfc8901213df1c873b1d024bf090bb3a61: macOS 15 ARM64 144177619823, Windows 144177620215, Ubuntu 144177620296 success. Raw logs verified consent/UID policy 11 subcases, before/after truthfulness, host/command guards, private preflight and publication denial; no Go FAIL/SKIP, modules verified. Operator reports clean native Go1.27.4 darwin/amd64 CGO=1 build, separately approved diagnostics-v4/p00-runtime-probe-v2 install root:wheel0700 7857088 bytes, SHA256 52561d74dca7c24d96a9c979a0a514d74563606bfcacb8bebfa251cc501f17f5; explicit local diagnostic-only opt-in. Probe exit1 phase=version; archive verified, manifest 11547, pinned Listener SHA256 80fd9a9e4d8b8c1d421199efda67dd922d787dd03245069430f88bf9c722d512, private_runtime/fixture_acl/effective_access all true; guard and before UID 8/8/8 snapshot_only=true, nonzero observed, diagnostic risk accepted=true, containment=false, live=false. version/post-version false, no final UID observation; no direct child exit/status captured. First retained fixture v1 and newly PUBLISHED fixture v2 retained; never reuse or release v2 reservation. Prior --version failure branch conflates start, nonzero exit, deadline and exact stdout mismatch; stderr discarded. Pinned upstream v2.338.2 Program.Main creates HostContext before command parsing; HostContext constructor calls LoadDefaultUserAgents, which reads .credentials if present and unconditionally requires nonempty valid .runner when present (IOUtil.LoadObject<RunnerSettings>(runnerFile,true) throws on empty). Existing empty config placeholders after effective access are therefore incompatible with reaching --version if initialization reaches this code; a strong source-backed incompatibility, not confirmed exact historical exception. Upstream references: https://github.com/actions/runner/blob/v2.338.2/src/Runner.Listener/Program.cs ; https://github.com/actions/runner/blob/v2.338.2/src/Runner.Common/HostContext.cs ; https://github.com/actions/runner/blob/v2.338.2/src/Runner.Sdk/Util/IOUtil.cs . Program also validates directory enumeration up every ancestor before command. Do not fill placeholders with fake credentials, bypass checks via environment, change ACL, delete configs, reuse or rerun existing fixture. Next inspect only bounded metadata/locally classified markers from retained v2 _diag, not raw log or credential files. Separate the unconfigured version-only layout from the one-shot JIT layout in design before any further execution; prior consent does not authorize a new published fixture. New bounded version-attempt classifier captures start status, waited exit code/reason, counts and exact stdout predicate, context and output-limit failure labels without raw stderr/stdout or paths. No launch/policy relaxation or changes to layout, no new installation or real Job; tests pending CI. NO-GO.


## CI #121 and private version-only layout separation
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47090228885 at ca19e773a8ec8b5547a95adb90e5f67638abdd6e: Ubuntu 144196913529, macOS 15 ARM64 144196913848, Windows 144196913883 success; raw logs confirm nine version failure classifications, bounded output, module verification and no Go FAIL/SKIP. Added internal materializeNativeVersionOnly and verifyNativeVersionOnlyTree on Unix using the existing pinned extraction/tree verification with a distinct exact placeholder set (_work/_diag only). No .runner/.credentials/.credentials_rsaparams or migrated config even empty; no extra root entries or symlink config. Existing sealed-only and JIT wrappers retain defaults; existing JIT and version-only verification mutually reject each other's layouts. Existing bounded metadata-only diag exception remains separate from prelaunch verification. Fourteen synthetic version layout cases plus reverse JIT rejection; no ACL publication, executable entry, new host install, new fixture or launch authorization. Existing v1/v2 fixtures and reservations unchanged. Tests pending hosted CI; no local execution claimed. Need separate version-only ACL/effective access and post-version verification tests, then new explicit operator approval for new fixture. NO-GO.


## CI #122 and hosted version-only publication boundary
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47098213332 at cd4b9401de8f05f9a8b0eda6aa1c9daf306f1738: Ubuntu 144224745366, Windows 144224745675, macOS 15 ARM64 144224745838 success; raw logs verify 14 layout cases on both Unix platforms, existing hosted preflight, no Go FAIL/SKIP and modules verified. New private namespace wrapper and version-only publication protocol native-version-only-publication-v1 use the same exclusive fence name but mutually reject the JIT protocol. Existing JIT public/library entry points and default layout remain unchanged. Version-only ACL publication is currently reachable only through hosted synthetic wrapper (daemon, opt-in, fresh /private/tmp/cifleet-version-only- scope); no physical diagnostic or production caller. No config ACL, only exact root and stage list/search/read attributes, stage exposed last. New hosted subtest uses actual distinct synthetic identities and inert archive, denied guard leaves private state, denies JIT path and cross-protocol verification/replay, denies config creation/case alias/payload writes/evidence access, checks ancestor listing and writable work/diag, rechecks full tree/ACL. Unix protocol regression checks both directions. Existing v1/v2 fixtures and reservations untouched. Pending CI, no local tests or actual Runner claimed. Post-version verification and fixed independent diagnostic remain open. New physical fixture execution requires separate operator approval. NO-GO.


## CI #123 and version-only post-version verification
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47099459037 at 8c4fc25b177d8dea57afa2d33084249feef3ed7e: macOS 15 ARM64 144229065875, Ubuntu 144229066374, Windows 144229066378 success. Raw logs show native version publication protocol, hosted ACL/access/config-denial/ancestor listing/JIT rejection, all modules verified, no Go FAIL/SKIP. Added read-only verifyPublishedNativeVersionOnlyAfter; only version-only policy admits bounded diagnostic log metadata after execution, never accepts JIT or enables launch. Verify exact version-only reservation, manifest, config absence, protected base/single-stage, root/stage ACL, payload ACL and work/diag ownership; inspect bounded diagnostic log group and no ACL, reobserve diagnostic metadata, never read log bodies. Existing strict prelaunch/JIT behavior retained. New hosted synthetic post-version cases: empty or valid diag, prelaunch rejects populated diag, rejects unexpected diag/work, unsafe log mode/group/ACL, config, wrong protocol; synthetic test restores its own data only. No actual Runner execution, no host changes, no new physical fixture, no new CLI or approval. CI pending. Independent fixed diagnostic integration and separate operator approval remain open. Same-UID interference and post-run snapshots not containment. NO-GO.


## CI #124 and independent version-only Intel diagnostic integration
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47101022528 at 5395085784466eff26512e9ab62b7fbf35a977a4: Ubuntu 144234497038, macOS 15 ARM64 144234497522, Windows 144234497691 success. Raw logs confirm hosted post-version verification, strict prelaunch rejection, unsafe diag/config/wrong protocol rejection, no Go FAIL/SKIP and all modules verified. Added fixed cmd/p00-version-only-probe at diagnostics-v5/p00-version-only-probe, independent runtime-version-only-v1/p00-job-stage.Version3; exact new local --accept-version-only-same-uid-risk opt-in, separately approved installation/execution still required. Intel root and dedicated UID502/GID20, protected executable/ancestors, production absence, retained v1 private boundary/full preflight and v2 published boundary/exact prior JIT reservation checked without reading mutable v2 content; this does not establish containment or grant reuse. New scope exclusive, pinned archive stdin, version-only protocol/ACL, fixed low-privilege effective access (all ancestors readable, config absent, work/diag writable, no payload/evidence mutation), exact official --version only, bounded output/child wait, post-version verifier and actual UID counts; attempt read-only post evidence even on version failure, no retry. No credentials, production publication or live JIT/Job; no prior fixture cleanup or modification. New host/consent/scope/CLI and synthetic process result tests pending CI. No local tests or Intel execution claimed. New execution requires operator approval including residual interference from retained published v2 and other same-UID processes. NO-GO.


## CI #125 and successful Intel version-only diagnostic — 2026-12-03

CI #125 https://github.com/jason22432150/ci-fleet-spec/actions/runs/47102564211 at 7fdeadd5e4bb7d46d47c43f796f92542752cc6d7: Ubuntu amd64 job 144239811994, Windows amd64 144239812453, macOS 15 ARM64 144239812668 success. Raw logs confirm command/consent/host/fixed-scope tests, exact/mismatch/nonzero synthetic process observations, version-only publication and post-version checks, module verification and no Go FAIL/SKIP.

Operator-reported actual users-iMac build: native Go1.27.4 darwin/amd64 GOAMD64=v1 CGO_ENABLED=1, vcs.modified=false, revision 7fdeadd5e4bb7d46d47c43f796f92542752cc6d7, binary /Users/user/p00-version-only-build.XPGvhIyN/p00-version-only-probe, SHA256 86001ece7497221d13147e646456e936c4f030dd72468994c6c8134c4873c613. Separately approved local install/execution via APPROVE and --accept-version-only-same-uid-risk. Protected path checks, retained fixtures and production absence reported verified. At 20:16 local time, diagnostics-v5/p00-version-only-probe root:wheel 0700, 7870336 bytes, installed SHA256 identical. Pinned actions-runner-osx-x64-2.338.2 archive SHA256 109fff505a34014a7e8d1acb850c33d404811102f572b8fb9788e2fff013cc49 verified.

Actual result (operator terminal output):

```json
{"phase":"complete","guard_uid_snapshot":{"matching_processes":9,"real_matches":9,"effective_matches":9,"snapshot_only":true},"uid_snapshot_before":{"matching_processes":8,"real_matches":8,"effective_matches":8,"snapshot_only":true},"uid_snapshot_after":{"matching_processes":9,"real_matches":9,"effective_matches":9,"snapshot_only":true},"uid_nonzero_observed":true,"same_uid_diagnostic_risk_accepted":true,"containment_verified":false,"archive_verified":true,"manifest_entries":11547,"listener_sha256":"80fd9a9e4d8b8c1d421199efda67dd922d787dd03245069430f88bf9c722d512","private_runtime_verified":true,"fixture_acl_verified":true,"effective_access_verified":true,"version_verified":true,"version_attempt":{"started":true,"exit":{"code":0,"reason":"success"},"stdout_bytes":8,"stderr_bytes":0,"output_limit_exceeded":false,"expected_stdout":true},"post_version_tree_verified":true,"uid_snapshot_zero_after":false,"live_launch_enabled":false,"version_only_layout":true,"retained_private_boundary_verified":true,"retained_published_boundary_verified":true}
```

Probe exit 0. The pinned official Listener --version completed with exact expected stdout (2.338.2 plus newline) and zero stderr bytes. Actual protected unconfigured runtime, ACL publication, effective access and post-version tree verified under cifleet UID502/GID20. V1 private and V2 published boundary checks passed; all three fixtures retained at /Library/Application Support/CI-Fleet/p00/{runtime-probe-v1,runtime-probe-v2,runtime-version-only-v1}. This completes the credential-free Intel version-only milestone, not P00 live acceptance. The result supports separating unconfigured version and JIT layouts, but does not identify the historical V2 failure conclusively. The UID counts 8 before / 9 after are snapshots, not containment or evidence of which process appeared. Do not reuse or remove any fixture, release reservations, stop services, run another version test or change host ACLs to obtain zero UID count. No new install or execution needed for unchanged version-only milestone.

Remaining independent gates: (1) offline source-backed JIT initialization/config schema and write/delete/update compatibility review, including pre-HostContext initialization order; synthetic tests only, no real JIT credential; (2) explicit separate operator decision on trusted-private Native LIVE residual risk (diagnostic-only A approval does not cover it); (3) exact sandbox workflow/binding, durable operator approval source and production Supervisor launch-time verification; (4) separate native build/install approval and sandbox-only GitHub App Actions Write/dispatch authorization; (5) real single-job terminal evidence, quarantine/recovery and remote cleanup review; (6) routing/platform P00 acceptance. Existing production zero-UID gate and NO-GO remain unchanged. Next development can proceed offline without repeating diagnostic tests. No live launch, credential request, sandbox mutation, production publication or host changes authorized by this record.


## CI #126 and offline JIT startup/identity review
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47107846794 at a6da2d429e706c09baa9f3823b232d3bf70091e1: Ubuntu 144258307684, macOS 15 ARM64 144258308320, Windows 144258308349 success; raw logs confirm version-only regression, all modules verified, no Go FAIL/SKIP. Pinned Runner source proves initial HostContext loads existing .runner before JIT processing, so the old empty placeholder layout cannot reach JIT write if it reaches this read. Version-only forbids root config creation; broad add_file would break the current root policy. Source also confirms save/refresh delete-recreate boundary. See docs/10-P00-JIT-BOOTSTRAP.md for detailed upstream sources and candidate design (pre-seed exact verified service-issued bytes PRIVATE before exposure, not implemented or approved). New offline-only settings identity review and 20 synthetic cases plus invalid binding rejection: exact AgentId/name, independently expected PoolId (not SetID), fixed _work/Ephemeral/DisableUpdate, bounded strict JSON; explicit pool field requirement conservative and actual schema unverified. No live caller or alteration to current layout validator, production ACL/zero-UID gate, credentials or launch. No new native test/host mutation; retain all existing fixtures. New CI pending. NO-GO.


## CI #127 and offline credential/RSA review
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47109764036 at 7bca275a44c01afcd4bc84f396314db9540c0223: macOS 15 ARM64 144265069912, Windows 144265070278, Ubuntu 144265070609 success; raw logs confirm all 20 settings subcases on all three, module verification, no Go FAIL/SKIP. Source-backed structural candidate follows pinned [CredentialData](https://github.com/actions/runner/blob/v2.338.2/src/Runner.Common/CredentialData.cs), [CredentialProvider](https://github.com/actions/runner/blob/v2.338.2/src/Runner.Listener/Configuration/CredentialProvider.cs), [OAuthCredential](https://github.com/actions/runner/blob/v2.338.2/src/Runner.Listener/Configuration/OAuthCredential.cs), [IRSAKeyManager](https://github.com/actions/runner/blob/v2.338.2/src/Runner.Listener/Configuration/IRSAKeyManager.cs), [RSAFileKeyManager](https://github.com/actions/runner/blob/v2.338.2/src/Runner.Listener/Configuration/RSAFileKeyManager.cs), and [StringUtil](https://github.com/actions/runner/blob/v2.338.2/src/Runner.Sdk/Util/StringUtil.cs). Added internal offline-only reviewNativeJITCredential: exact Scheme/Data, strict nested JSON, OAuthAccessToken nonempty token only (not authenticity), OAuth expected independently supplied exact HTTPS authorization/endpoint/V2 URL and clientId; conservative explicit known fields, no credentials returned or logged. Added reviewNativeJITRSA: eight exact lower-case serialized byte-array fields, bounded canonical Base64, conservative 2048-bit/e65537 candidate (local upstream uses 2048, actual service unknown), standard Go RSA Validate, prime and CRT consistency checks. Synthetic tests use .invalid endpoints and a disposable in-memory generated RSA key; no remote service, key export/persistence/signing or actual Runner. 19 credential cases, six HTTPS negatives and 12 RSA cases. No modification to production validator or call sites; no actual schema/token expiry/endpoint provenance/key ownership verified. Conservative casing, sizes and allowlists may reject legitimate service variants; do not relax without evidence. Next private pre-seed architecture review only; no real credentials or host changes. Tests pending CI. NO-GO.


## CI #128 and integrated offline JIT bootstrap review
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47110971058 at 5a45ce16b36e2eaaa7c4aaeeea7887ab6ad8c0fa: Ubuntu 144269342406, macOS 15 ARM64 144269342979, Windows 144269343010 success; raw logs confirm Credential/RSA parent tests and all 31 subcases, six inline HTTPS denials, modules verified, no Go FAIL/SKIP. Added internal reviewNativeJITBootstrap using existing bounded strict outer layout plus all three inner reviews. Independently expected binding/pool, ServerUrl/ServerUrlV2 and credential endpoint/scheme; require at least one service URL and exact HTTPS equality. GitHubUrl absent/empty or independently expected exact sandbox URL. Conservative exact settings subset rejects unreviewed fields (including flow flags, session recovery, monitor socket); this intentionally may reject real service payloads and is NOT a claim of full service schema support. Fixed failure categories layout/settings/credential/RSA without echoing secrets. No payload/hash returned, disk/remote calls, actual token, launch authority or production call sites. Shared synthetic RSA fixture builder and 20 integrated cases plus invalid envelope. No private pre-seed implemented, no production changes; new tests pending hosted CI. Next design review of secret lifetime, one-shot protected initialization and failure quarantine; no live payload or host modifications. NO-GO.


## CI #129 and one-shot private initialization intent (offline only)
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47112364366 at 6453937af3c16057fb6c4f7177849b0fa61dc3e1: macOS 15 ARM64 144284577855, Windows 144284580804, Ubuntu 144284580811 success; raw logs verify 20 integrated bootstrap cases and parent test per platform, no Go FAIL/SKIP, all modules verified. Added Unix internal initialization intent seam with separate p00-jit-initialization/intent.json (native-jit-initialization-intent-v1), exact nonsecret NativeJobBinding and dedicated UID/GID; no credentials, endpoints, secret digests, approval or initialized/launch claim. Exclusive mkdir, O_EXCL, sync file/dir, exact bounded nofollow read and ownership/single-link/mode/inventory checks; states absent_observed, intent_recorded, retained_or_unverified. Existing intent (even matching) is never resumable; partial/tampered/linked slot retained and all replay denied. Require absence of publication slot, but the two filesystem slots are not an atomic cross-gate interlock; future integration needs protected ancestors/ACL and shared serialized authority. Existing production publication and zero-UID gates unchanged. 15 Unix synthetic cases including concurrent attempts, incomplete and tampered records, links, wrong identity, prior publication, invalid modes, cancellation. No preseed data writes, credentials, live callers or host modifications; pending CI. Next use disposable synthetic-only private config write/verify with this intent before any production consideration. NO-GO.


## CI #130 and synthetic private seed write/verify experiment
Run https://github.com/jason22432150/ci-fleet-spec/actions/runs/47118583597 at 5566b7dd90ffe6005ea63f11318dd84cfe245ff1: Ubuntu 144296187053, macOS 15 ARM64 144296187394, Windows 144296187452 success. Raw logs confirm 15 Unix initialization reservation subcases and parent test on Linux/macOS, module verification and no Go FAIL/SKIP; Windows regression does not run Unix-only tests. Added native_jit_synthetic_seed_unix_test.go only: test-binary helpers on disposable t.TempDir with fixed inert, deliberately non-Runner JSON markers for .runner/.credentials/.credentials_rsaparams, never actual credentials or arbitrary bytes. Reserve exact nonsecret intent before root creation and any config write, exclusive 0700 root and 0600 files, fsync file/directories, bounded nofollow exact-byte readback, owner/group/single-link and exact inventory rechecks; cancellation after first/second file retains intent and partial state, no retry, repair, release or cleanup within initializer. 15 Unix test cases including concurrency, preexisting root, partial intent, existing publication, cancellation, tamper, mode, missing/extra file, link and wrong binding. Test teardown only removes disposable fixture. Actual filesystem identity is hosted test user, not cifleet; no ACL or pinned package integration and no durable completion record yet. Byte verification is observation, not proof of successful lifecycle or launch permission. Separate intent/publication slots remain non-atomic, existing production gates unchanged. No runtime implementation or actual host/credential writes; pending CI. Next integrate synthetic-only exact tree validation and durable nonsecret completion evidence before considering a production preseed path. NO-GO.
