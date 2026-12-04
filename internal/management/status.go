// Package management exposes read-only, historical diagnostics for the
// future CLI and dashboard. It does not expose management credentials,
// executable ledgers, live runner status or admission authority.
package management

import (
 "errors"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/capacity"
)

var ErrStatusUnavailable=errors.New("historical checkpoint status unavailable")

type LifecycleCounts struct{
 Reserved int `json:"reserved"`
 Provisioning int `json:"provisioning"`
 Ready int `json:"ready"`
 Busy int `json:"busy"`
 Cleaning int `json:"cleaning"`
 Quarantined int `json:"quarantined"`
 Released int `json:"released"`
}

// Status is intentionally aggregate-only. These are reservation records,
// not counts of running jobs or individual runners. No source identifiers,
// raw checkpoint, paths, credentials, or live availability are exported.
type Status struct{
 SchemaVersion int `json:"schema_version"`
 Source string `json:"source"`
 Revision int64 `json:"checkpoint_revision"`
 CheckpointAt time.Time `json:"checkpoint_at"`
 InspectedAt time.Time `json:"inspected_at"`
 Relation capacity.RecoveryRelation `json:"recovery_relation"`
 HistoricalHosts int `json:"historical_hosts"`
 HistoricalAgents int `json:"historical_agents"`
 HistoricalPools int `json:"historical_pools"`
 ReservationRecords int `json:"reservation_records"`
 Lifecycle LifecycleCounts `json:"lifecycle_records"`
 SnapshotWithinMaxAge bool `json:"snapshot_within_max_age"`
 LiveStatusKnown bool `json:"live_status_known"`
 AdmissionAllowed bool `json:"admission_allowed"`
 ReleaseAllowed bool `json:"release_allowed"`
 CleanupAllowed bool `json:"cleanup_allowed"`
}

// InspectStatus takes a canonical checkpoint payload and explicit revision
// and expected generation. No anchor is accepted from the same source;
// this diagnostic always reports unanchored history. It never opens a DB,
// refreshes inventory, reconstructs live state or authorizes an action.
func InspectStatus(payload []byte,revision int64,generation string,now time.Time)(Status,error){
 cp,err:=capacity.DecodeCheckpoint(payload)
 if err!=nil{return Status{},ErrStatusUnavailable}
 report,err:=capacity.InspectRecovery(capacity.StoredCheckpoint{Revision:revision,Checkpoint:cp},generation,now,nil)
 if err!=nil{return Status{},ErrStatusUnavailable}
 out:=Status{SchemaVersion:1,Source:"offline_checkpoint",Revision:report.Revision,
 CheckpointAt:report.LastNow.UTC(),InspectedAt:now.UTC(),Relation:report.Relation,
 HistoricalHosts:len(cp.Baseline.Hosts),HistoricalAgents:len(cp.Baseline.Agents),HistoricalPools:len(cp.Baseline.Pools),
 ReservationRecords:len(report.Entries),SnapshotWithinMaxAge:now.Sub(report.LastNow)<=cp.Baseline.MaxAge}
 for _,e:=range report.Entries{
  switch e.Lifecycle.State{
  case capacity.Reserved:out.Lifecycle.Reserved++
  case capacity.Provisioning:out.Lifecycle.Provisioning++
  case capacity.Ready:out.Lifecycle.Ready++
  case capacity.Busy:out.Lifecycle.Busy++
  case capacity.Cleaning:out.Lifecycle.Cleaning++
  case capacity.Quarantined:out.Lifecycle.Quarantined++
  case capacity.Released:out.Lifecycle.Released++
  default:return Status{},ErrStatusUnavailable
  }
 }
 return out,nil
}
