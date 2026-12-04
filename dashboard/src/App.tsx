import { useEffect, useRef, useState } from "react";
import { readDesktopBridge, type OfflineBridgeState } from "./offlineBridge.ts";
import { maxStatusBytes, parseHistoricalStatus, states, type HistoricalStatus, type LifecycleState } from "./status.ts";

const labels: Record<LifecycleState, string> = {
  reserved: "已預約", provisioning: "建立中", ready: "就緒", busy: "忙碌",
  cleaning: "清理中", quarantined: "隔離", released: "已釋放紀錄",
};
function Metric({ label, value }: { label: string; value: number | undefined }) {
  return <section className="metric"><span>{label}</span><strong>{value ?? "—"}</strong><small>歷史紀錄，非即時狀態</small></section>;
}
export function App() {
  const [bridge, setBridge] = useState<OfflineBridgeState>("unavailable");
  useEffect(() => {
    let active = true;
    void readDesktopBridge().then(value => { if (active) setBridge(value); });
    return () => { active = false; };
  }, []);
  const [status, setStatus] = useState<HistoricalStatus | null>(null);
  const [notice, setNotice] = useState("尚未匯入診斷資料");
  const sequence = useRef(0);
  const fileInput = useRef<HTMLInputElement>(null);
  function clear() {
    sequence.current++;
    setStatus(null);
    setNotice("尚未匯入診斷資料");
    if (fileInput.current) fileInput.current.value = "";
  }
  async function importFile(file: File | undefined) {
    const id = ++sequence.current;
    setStatus(null);
    setNotice(file ? "正在驗證歷史資料" : "尚未匯入診斷資料");
    if (!file) return;
    try {
      if (file.size > maxStatusBytes) throw new Error("too large");
      const raw = await file.arrayBuffer();
      if (raw.byteLength > maxStatusBytes) throw new Error("too large");
      const data = parseHistoricalStatus(new TextDecoder("utf-8", { fatal: true }).decode(raw));
      if (sequence.current !== id) return;
      setStatus(data);
      setNotice("已匯入歷史資料，來源尚未驗證");
    } catch {
      if (sequence.current !== id) return;
      setStatus(null);
      setNotice("無法讀取歷史狀態資料；未載入任何紀錄");
    }
  }
  return <main className="shell">
    <header className="top"><div><p className="eyebrow">CI FLEET / OFFLINE DIAGNOSTICS</p><h1>系統總覽</h1><p>本機診斷快照檢視器</p></div><span className="pill">離線模式</span></header>
    <aside className="warning"><strong>即時狀態未知 · 本地調度未啟用</strong><p>這不是 Controller 連線介面。匯入的資料不代表目前 Runner、Job 或主機狀態，也不具備任何執行或釋放權限。</p></aside>
    <section className="import-panel" aria-labelledby="import-title">
      <div><h2 id="import-title">匯入診斷資料</h2><p>僅接受 cifleet-inspect 輸出的 aggregate JSON（最大 64 KiB）。檔案在此瀏覽器內處理，不上傳。</p></div>
      <div className="actions"><label className="file-label">選擇 JSON<input ref={fileInput} type="file" accept=".json,application/json" onChange={e => { void importFile(e.currentTarget.files?.[0]); e.currentTarget.value = ""; }} /></label><button type="button" onClick={clear}>清除</button></div>
      <p role="status" aria-live="polite">{notice}</p>
    </section>
    <section className="metrics" aria-label="歷史統計">
      <Metric label="實體主機" value={status?.historical_hosts}/><Metric label="Agent" value={status?.historical_agents}/>
      <Metric label="Runner Pool" value={status?.historical_pools}/><Metric label="Reservation 紀錄" value={status?.reservation_records}/>
    </section>
    <div className="details">
      <section className="panel"><h2>Reservation 生命週期</h2><p>統計的是預約紀錄，並非個別 Runner 或正在執行的 Job。</p>
        <dl className="rows">{states.map(state => <div key={state}><dt>{labels[state]}</dt><dd>{status?.lifecycle_records[state] ?? "—"}</dd></div>)}</dl>
      </section>
      <section className="panel"><h2>資料來源與安全狀態</h2>
        <dl className="rows"><div><dt>即時執行中 Job</dt><dd>未知</dd></div><div><dt>Checkpoint Revision</dt><dd>{status?.checkpoint_revision ?? "—"}</dd></div>
        <div><dt>快照時間（UTC）</dt><dd>{status?.checkpoint_at ?? "—"}</dd></div><div><dt>診斷時間（UTC）</dt><dd>{status?.inspected_at ?? "—"}</dd></div>
        <div><dt>診斷當時的快照時效</dt><dd>{status ? status.snapshot_within_max_age ? "符合當時限制" : "已逾當時限制" : "未知"}</dd></div>
        <div><dt>復原錨點</dt><dd>{status ? "未驗證（unanchored）" : "—"}</dd></div>
        <div><dt>調度 / 釋放 / 清理</dt><dd>未啟用</dd></div></dl>
        <p className="muted">格式驗證不等於來源認證；時效欄位只反映產生診斷時的判定。</p>
      </section>
    </div>
    <footer>CI Fleet · 唯讀離線預覽 · Schema v1 · <span id="offline-bridge-state">{bridge === "offline-v1" ? "桌面唯讀橋接 v1（非 Controller）" : "桌面唯讀橋接未確認"}</span></footer>
  </main>;
}
