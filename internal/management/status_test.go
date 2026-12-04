package management

import (
 "encoding/json"
 "errors"
 "strings"
 "testing"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/capacity"
 "github.com/jason22432150/ci-fleet-spec/internal/routing"
)

func statusFixture(t *testing.T,state capacity.ReservationState,rev uint64)([]byte,time.Time,int64){
 t.Helper()
 now:=time.Date(2026,12,4,0,0,0,0,time.UTC)
 p:=routing.Platform{OS:"macos",Arch:"arm64"}
 need:=capacity.Resources{CPU:2000,Memory:4096,Disk:16384}
 budget:=capacity.Budget{Resources:capacity.Resources{CPU:8000,Memory:16384,Disk:65536},Slots:4,Verified:true,ObservedAt:now}
 agent:=capacity.Agent{ID:"private-agent",HostID:"private-host",Platform:p,OSVersion:"15",SDKs:map[string]string{"xcode":"16.4"},
 Provider:"native",RepositoryID:7,Online:true,ProviderReady:true,PowerAllowed:true,Budget:budget}
 profile:=capacity.Profile{RepositoryID:7,Platform:p,OSVersion:"15",SDKs:map[string]string{"xcode":"16.4"},PerRunner:need}
 cp:=capacity.Checkpoint{Version:1,Generation:"private-generation",LastNow:now,
 Baseline:capacity.LedgerConfig{MaxAge:time.Minute,Hosts:[]capacity.Host{{ID:"private-host",Budget:budget}},Agents:[]capacity.Agent{agent},
 Pools:[]capacity.Pool{{ID:"private-pool",Profile:profile,RepositoryTrustVerified:true,Remaining:4,Verified:true,ObservedAt:now}}},
 Entries:[]capacity.CheckpointEntry{{Reservation:capacity.Reservation{Request:capacity.ReserveRequest{ID:"private-reservation",PoolID:"private-pool",AgentID:"private-agent",Count:2},
 HostID:"private-host",RepositoryID:7,PerRunner:need,CreatedAt:now},Lifecycle:capacity.Lifecycle{State:state,Revision:rev,UpdatedAt:now}}}}
 raw,err:=capacity.EncodeCheckpoint(cp);if err!=nil{t.Fatal(err)}
 return raw,now,1+int64(rev)
}

func TestStatusHistoricalLifecycle(t *testing.T){
 for _,tc:=range []struct{state capacity.ReservationState;rev uint64;counts LifecycleCounts}{
 {capacity.Reserved,1,LifecycleCounts{Reserved:1}},
 {capacity.Provisioning,2,LifecycleCounts{Provisioning:1}},
 {capacity.Ready,3,LifecycleCounts{Ready:1}},
 {capacity.Busy,4,LifecycleCounts{Busy:1}},
 {capacity.Cleaning,2,LifecycleCounts{Cleaning:1}},
 {capacity.Quarantined,2,LifecycleCounts{Quarantined:1}},
 {capacity.Released,3,LifecycleCounts{Released:1}},
 }{t.Run(string(tc.state),func(t *testing.T){
  raw,now,rev:=statusFixture(t,tc.state,tc.rev)
  got,err:=InspectStatus(raw,rev,"private-generation",now)
  if err!=nil||got.SchemaVersion!=1||got.Source!="offline_checkpoint"||got.Relation!=capacity.RecoveryUnanchored||
   got.LiveStatusKnown||got.AdmissionAllowed||got.ReleaseAllowed||got.CleanupAllowed||
   got.ReservationRecords!=1||got.Lifecycle!=tc.counts||got.HistoricalHosts!=1||got.HistoricalAgents!=1||got.HistoricalPools!=1||
   !got.SnapshotWithinMaxAge||got.Revision!=rev{t.Fatal("unexpected status",got,err)}
  data,err:=json.Marshal(got);if err!=nil||strings.Contains(string(data),"private-"){t.Fatal("identity leaked")}
  stale,err:=InspectStatus(raw,rev,"private-generation",now.Add(time.Minute+time.Second))
  if err!=nil||stale.SnapshotWithinMaxAge||stale.LiveStatusKnown||stale.AdmissionAllowed{t.Fatal("stale history misclassified",err)}
 })}
}

func TestStatusRejectsInvalid(t *testing.T){
 raw,now,rev:=statusFixture(t,capacity.Reserved,1)
 for _,name:=range []string{"generation","revision","future checkpoint","zero clock","malformed","trailing newline"}{t.Run(name,func(t *testing.T){
  payload:=raw;generation:="private-generation";at:=now;n:=rev
  switch name{
  case "generation":generation="other"
  case "revision":n++
  case "future checkpoint":at=now.Add(-time.Second)
  case "zero clock":at=time.Time{}
  case "malformed":payload=[]byte("not-json-private-secret")
  case "trailing newline":payload=append(append([]byte(nil),raw...),byte(10))
  }
  got,err:=InspectStatus(payload,n,generation,at)
  if !errors.Is(err,ErrStatusUnavailable)||got!=(Status{}){t.Fatal("invalid status",got,err)}
 })}
}
