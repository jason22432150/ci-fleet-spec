// The browser accepts only the aggregate CLI contract, never a raw checkpoint.
export const maxStatusBytes = 64 * 1024;
export const states = ["reserved", "provisioning", "ready", "busy", "cleaning", "quarantined", "released"] as const;
export type LifecycleState = typeof states[number];
export type HistoricalStatus = Readonly<{
  schema_version: 1;
  source: "offline_checkpoint";
  checkpoint_revision: number;
  checkpoint_at: string;
  inspected_at: string;
  recovery_relation: "unanchored";
  historical_hosts: number;
  historical_agents: number;
  historical_pools: number;
  reservation_records: number;
  lifecycle_records: Readonly<Record<LifecycleState, number>>;
  snapshot_within_max_age: boolean;
  live_status_known: false;
  admission_allowed: false;
  release_allowed: false;
  cleanup_allowed: false;
}>;
const fields = ["schema_version", "source", "checkpoint_revision", "checkpoint_at", "inspected_at", "recovery_relation",
  "historical_hosts", "historical_agents", "historical_pools", "reservation_records", "lifecycle_records",
  "snapshot_within_max_age", "live_status_known", "admission_allowed", "release_allowed", "cleanup_allowed"];
function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function exactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}
function count(value: unknown, max: number): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && value <= max;
}
// Go emits UTC RFC3339Nano. Keep submillisecond precision for ordering and
// reject normalized invalid dates (e.g. February 30).
function timestamp(value: unknown): bigint | null {
  if (typeof value !== "string") return null;
  const m = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$/.exec(value);
  if (!m) return null;
  const ms = Date.parse(m[1] + "Z");
  if (!Number.isFinite(ms) || new Date(ms).toISOString().slice(0, 19) !== m[1]) return null;
  return BigInt(ms) * 1000000n + BigInt((m[2] ?? "").padEnd(9, "0"));
}
export function parseHistoricalStatus(text: string): HistoricalStatus {
  const denied = () => new Error("無法讀取歷史狀態資料");
  if (text.length > maxStatusBytes || new TextEncoder().encode(text).length > maxStatusBytes) throw denied();
  let raw: unknown;
  try { raw = JSON.parse(text); } catch { throw denied(); }
  if (!record(raw) || !exactKeys(raw, fields) || raw.schema_version !== 1 ||
      raw.source !== "offline_checkpoint" || raw.recovery_relation !== "unanchored" ||
      !count(raw.checkpoint_revision, 1 + 7 * 65536) || raw.checkpoint_revision === 0 ||
      !count(raw.historical_hosts, 4096) || !count(raw.historical_agents, 4096) ||
      !count(raw.historical_pools, 4096) || !count(raw.reservation_records, 65536) ||
      typeof raw.snapshot_within_max_age !== "boolean" || raw.live_status_known !== false ||
      raw.admission_allowed !== false || raw.release_allowed !== false || raw.cleanup_allowed !== false ||
      !record(raw.lifecycle_records) || !exactKeys(raw.lifecycle_records, states)) throw denied();
  const checkpoint = timestamp(raw.checkpoint_at), inspected = timestamp(raw.inspected_at);
  if (checkpoint === null || inspected === null || inspected < checkpoint) throw denied();
  // Reconstruct rather than returning the parsed object or any unknown field.
  const lifecycle = {} as Record<LifecycleState, number>;
  let total = 0, minRevision = 1, maxRevision = 1;
  const min = [1, 2, 3, 4, 2, 2, 3], max = [1, 2, 3, 4, 5, 6, 7];
  for (const [index, state] of states.entries()) {
    const n = raw.lifecycle_records[state];
    if (!count(n, 65536)) throw denied();
    lifecycle[state] = n;
    total += n;
    minRevision += n * min[index];
    maxRevision += n * max[index];
  }
  if (total !== raw.reservation_records ||
      raw.checkpoint_revision < minRevision || raw.checkpoint_revision > maxRevision ||
      (total > 0 && (!raw.historical_hosts || !raw.historical_agents || !raw.historical_pools))) throw denied();
  return Object.freeze({
    schema_version: 1, source: "offline_checkpoint", recovery_relation: "unanchored",
    checkpoint_revision: raw.checkpoint_revision, checkpoint_at: raw.checkpoint_at as string,
    inspected_at: raw.inspected_at as string, historical_hosts: raw.historical_hosts,
    historical_agents: raw.historical_agents, historical_pools: raw.historical_pools,
    reservation_records: raw.reservation_records, lifecycle_records: Object.freeze(lifecycle),
    snapshot_within_max_age: raw.snapshot_within_max_age, live_status_known: false,
    admission_allowed: false, release_allowed: false, cleanup_allowed: false,
  });
}
