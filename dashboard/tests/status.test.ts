import test from "node:test";
import assert from "node:assert/strict";
import { parseHistoricalStatus, maxStatusBytes } from "../src/status.ts";
function fixture() {
  return {schema_version:1,source:"offline_checkpoint",checkpoint_revision:8,
    checkpoint_at:"2026-12-04T00:00:00.000000001Z",inspected_at:"2026-12-04T00:00:00.000000002Z",
    recovery_relation:"unanchored",historical_hosts:1,historical_agents:2,historical_pools:2,reservation_records:2,
    lifecycle_records:{reserved:0,provisioning:0,ready:0,busy:1,cleaning:0,quarantined:0,released:1},
    snapshot_within_max_age:true,live_status_known:false,admission_allowed:false,release_allowed:false,cleanup_allowed:false};
}
test("valid aggregate status remains historical and immutable",()=>{
 const raw=fixture();raw.checkpoint_revision=8;
 const status=parseHistoricalStatus(JSON.stringify(raw));
 assert.equal(status.lifecycle_records.busy,1);
 assert.equal(status.live_status_known,false);
 assert.equal(status.release_allowed,false);
 assert.ok(Object.isFrozen(status));assert.ok(Object.isFrozen(status.lifecycle_records));
});
test("explicit empty snapshot is distinct from no data",()=>{
 const raw=fixture();raw.reservation_records=0;raw.checkpoint_revision=1;
 raw.lifecycle_records.busy=0;raw.lifecycle_records.released=0;
 assert.equal(parseHistoricalStatus(JSON.stringify(raw)).reservation_records,0);
});
test("staleness describes inspection time only",()=>{
 const raw=fixture();raw.snapshot_within_max_age=false;
 assert.equal(parseHistoricalStatus(JSON.stringify(raw)).snapshot_within_max_age,false);
});
for(const [name,change] of [
 ["schema",r=>r.schema_version=2],["source",r=>r.source="live"],["anchor",r=>r.recovery_relation="exact"],
 ["live",r=>r.live_status_known=true],["admission",r=>r.admission_allowed=true],
 ["release",r=>r.release_allowed=true],["cleanup",r=>r.cleanup_allowed=true],
 ["extra field",r=>r.secret="private-token"],["missing field",r=>delete r.historical_agents],
 ["fractional",r=>r.historical_hosts=1.5],["negative",r=>r.historical_agents=-1],
 ["huge",r=>r.historical_pools=4097],["wrong type",r=>r.reservation_records="2"],
 ["lifecycle sum",r=>r.lifecycle_records.busy=0],["lifecycle extra",r=>r.lifecycle_records.unknown=0],
 ["lifecycle missing",r=>delete r.lifecycle_records.cleaning],["invalid date",r=>r.checkpoint_at="2026-02-30T00:00:00Z"],
 ["nanosecond rollback",r=>r.inspected_at="2026-12-04T00:00:00Z"],
 ["zero revision",r=>r.checkpoint_revision=0],["revision gap",r=>r.checkpoint_revision=16],["revision too low",r=>r.checkpoint_revision=5],
 ["missing host",r=>r.historical_hosts=0],["freshness type",r=>r.snapshot_within_max_age="true"]
] as const){
 test("reject "+name,()=>{const raw=fixture();change(raw as never);assert.throws(()=>parseHistoricalStatus(JSON.stringify(raw)),/無法讀取歷史狀態資料/);});
}
test("malformed and oversized input",()=>{
 for(const raw of ["null","[]","private-secret"," ".repeat(maxStatusBytes+1),"中".repeat(maxStatusBytes/2)])
  assert.throws(()=>parseHistoricalStatus(raw),/無法讀取歷史狀態資料/);
});

import { readOfflineBridge } from "../src/offlineBridge.ts";
test("native bridge requests only fixed command and accepts exact version", async () => {
  let calls = 0;
  const state = await readOfflineBridge(async (command, args) => {
    calls++;
    assert.equal(command, "offline_bridge_info");
    assert.deepEqual(args, {});
    return "cifleet-offline-bridge-v1";
  });
  assert.equal(calls, 1);
  assert.equal(state, "offline-v1");
});
test("native bridge absent, failure, malformed and timeout remain unavailable", async () => {
  assert.equal(await readOfflineBridge(undefined), "unavailable");
  assert.equal(await readOfflineBridge(async () => { throw Error("private message"); }), "unavailable");
  for (const value of [true, null, {}, "cifleet-offline-bridge-v2", "cifleet-offline-bridge-v1\n"]) {
    assert.equal(await readOfflineBridge(async () => value), "unavailable");
  }
  assert.equal(await readOfflineBridge(() => new Promise(() => {}), 5), "unavailable");
});
