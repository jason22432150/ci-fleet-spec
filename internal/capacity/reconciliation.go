package capacity

import (
 "errors"
 "time"
)

var ErrReconciliationUnverified = errors.New("reconciliation input unverified")

type ReconcileDisposition string

const (
 ReconcileHold ReconcileDisposition = "hold_unverified"
 ReconcileBusy ReconcileDisposition = "hold_busy"
 ReconcilePresent ReconcileDisposition = "hold_present"
 ReconcileConflict ReconcileDisposition = "hold_conflict"
 ReconcilePending ReconcileDisposition = "hold_pending_start"
 ReconcileQuarantined ReconcileDisposition = "hold_quarantined"
 ReconcileTerminalReview ReconcileDisposition = "terminal_review_only"
 ReconcileTombstoneReview ReconcileDisposition = "tombstone_review_only"
)

type ReconcileReason string

const (
 ReasonMissing ReconcileReason = "missing_observation"
 ReasonUntrusted ReconcileReason = "untrusted_or_incomplete"
 ReasonStale ReconcileReason = "stale_or_future_observation"
 ReasonOffline ReconcileReason = "host_or_agent_unavailable"
 ReasonBusy ReconcileReason = "busy_runner_observed"
 ReasonPresent ReconcileReason = "runner_present"
 ReasonMismatch ReconcileReason = "local_remote_or_history_conflict"
 ReasonPending ReconcileReason = "pending_start_observed"
 ReasonUnfenced ReconcileReason = "start_fence_unverified"
 ReasonAnchor ReconcileReason = "history_not_exactly_anchored"
 ReasonState ReconcileReason = "lifecycle_not_terminal"
 ReasonOperator ReconcileReason = "operator_review_required"
 ReasonReview ReconcileReason = "eligible_for_independent_review_only"
)

// Each observation is an assertion from a future trusted collector.
// Complete covers the entire batch and ownership scope, not one process.
// Verified is not cryptographic verification performed by this package.
type RunnerObservation struct {
 ObservedAt time.Time
 Verified, Complete bool
 Present, Busy int64
}

type NodeObservation struct {
 ObservedAt time.Time
 Verified, Available bool
}

type StartObservation struct {
 ObservedAt time.Time
 Verified, Complete, FenceVerified bool
 Pending int64
}

// Each record is bound to the exact inventory generation, durable
// revision and payload via ReconcileBatch, and to the exact reservation
// identity and lifecycle revision below. No partial-batch credit.
type ReconcileObservation struct {
 ReservationID, HostID, AgentID, PoolID string
 RepositoryID int64
 Count int64
 LifecycleRevision uint64
 Host, Agent NodeObservation
 Local, Remote RunnerObservation
 Start StartObservation
 OperatorReviewed bool
}

type ReconcileBatch struct {
 Generation, PayloadSHA256 string
 Revision int64
 Observations []ReconcileObservation
}

type ReconcileEntry struct {
 ReservationID, HostID, AgentID string
 State ReservationState
 Disposition ReconcileDisposition
 Reason ReconcileReason
}

type ReconcileReport struct {
 Generation, PayloadSHA256 string
 Revision int64
 Relation RecoveryRelation
 Entries []ReconcileEntry
 // Always false: policy output never authorizes any external effect.
 AdmissionAllowed, ReleaseAllowed, CleanupAllowed bool
}

func freshReconcileTime(at,lower,now time.Time,age time.Duration)bool{
 return !at.IsZero()&&!at.Before(lower)&&!at.After(now)&&now.Sub(at)<=age
}

func classifyObservation(e RecoveryEntry,o ReconcileObservation,lower,now time.Time,age time.Duration,relation RecoveryRelation)(ReconcileDisposition,ReconcileReason){
 if !o.Host.Verified||!o.Agent.Verified||!o.Local.Verified||!o.Local.Complete||
  !o.Remote.Verified||!o.Remote.Complete||!o.Start.Verified||!o.Start.Complete{
  return ReconcileHold,ReasonUntrusted
 }
 // Independent times must be at or after this exact checkpoint.
 for _,at:=range []time.Time{o.Host.ObservedAt,o.Agent.ObservedAt,o.Local.ObservedAt,o.Remote.ObservedAt,o.Start.ObservedAt}{
  if !freshReconcileTime(at,lower,now,age){return ReconcileHold,ReasonStale}
 }
 if !o.Host.Available||!o.Agent.Available{return ReconcileHold,ReasonOffline}
 // Positive evidence is never interpreted as absence. Released history
 // with any observed presence/pending start is a conflict, not reuse.
 if e.Lifecycle.State==Released&&(o.Local.Present>0||o.Remote.Present>0||o.Start.Pending>0){
  return ReconcileConflict,ReasonMismatch
 }
 if o.Local.Busy>0||o.Remote.Busy>0{return ReconcileBusy,ReasonBusy}
 if o.Local.Present!=o.Remote.Present{return ReconcileConflict,ReasonMismatch}
 if o.Start.Pending>0{return ReconcilePending,ReasonPending}
 if o.Local.Present>0{return ReconcilePresent,ReasonPresent}
 if !o.Start.FenceVerified{return ReconcileHold,ReasonUnfenced}
 if relation!=RecoveryExact{return ReconcileHold,ReasonAnchor}
 switch e.Lifecycle.State{
 case Cleaning:
  return ReconcileTerminalReview,ReasonReview
 case Quarantined:
  if !o.OperatorReviewed{return ReconcileQuarantined,ReasonOperator}
  return ReconcileTerminalReview,ReasonReview
 case Released:
  return ReconcileTombstoneReview,ReasonReview
 default:
  return ReconcileHold,ReasonState
 }
}

// InspectReconciliation is a pure, bounded, read-only decision policy.
// It validates the checkpoint itself, never consumes a caller-authored
// RecoveryReport, and rejects duplicate, unknown or misbound records.
// Missing evidence is a hold. No TerminalEvidence, executable commands,
// release credits, stop/cleanup instructions, or runnable ledger emerge.
func InspectReconciliation(current StoredCheckpoint,expectedGeneration string,now time.Time,anchor *StoredCheckpoint,batch ReconcileBatch)(ReconcileReport,error){
 recovery,err:=InspectRecovery(current,expectedGeneration,now,anchor)
 if err!=nil{return ReconcileReport{},err}
 if batch.Generation!=recovery.Generation||batch.Revision!=recovery.Revision||
  batch.PayloadSHA256!=recovery.PayloadSHA256||len(batch.Observations)>len(recovery.Entries){
  return ReconcileReport{},ErrReconciliationUnverified
 }
 expected:=make(map[string]RecoveryEntry,len(recovery.Entries))
 for _,e:=range recovery.Entries{expected[e.Reservation.Request.ID]=e}
 observed:=make(map[string]ReconcileObservation,len(batch.Observations))
 for _,o:=range batch.Observations{
  e,ok:=expected[o.ReservationID]
  if !ok{return ReconcileReport{},ErrReconciliationUnverified}
  if _,duplicate:=observed[o.ReservationID];duplicate{return ReconcileReport{},ErrReconciliationUnverified}
  r:=e.Reservation
  if o.HostID!=r.HostID||o.AgentID!=r.Request.AgentID||o.PoolID!=r.Request.PoolID||
   o.RepositoryID!=r.RepositoryID||o.Count!=r.Request.Count||o.LifecycleRevision!=e.Lifecycle.Revision||
   o.Local.Present<0||o.Remote.Present<0||o.Local.Busy<0||o.Remote.Busy<0||o.Start.Pending<0||
   o.Local.Busy>o.Local.Present||o.Remote.Busy>o.Remote.Present{
   return ReconcileReport{},ErrReconciliationUnverified
  }
  observed[o.ReservationID]=o
 }
 report:=ReconcileReport{Generation:recovery.Generation,Revision:recovery.Revision,
  PayloadSHA256:recovery.PayloadSHA256,Relation:recovery.Relation,Entries:make([]ReconcileEntry,0,len(recovery.Entries))}
 for _,e:=range recovery.Entries{
  r:=e.Reservation
  disposition,reason:=ReconcileHold,ReasonMissing
  if o,ok:=observed[r.Request.ID];ok{
   disposition,reason=classifyObservation(e,o,recovery.LastNow,now,current.Checkpoint.Baseline.MaxAge,recovery.Relation)
   // Counts above the reserved batch indicate unexpected instances.
   // Even a busy observation remains protected by unconditional denial.
   if o.Local.Present>r.Request.Count||o.Remote.Present>r.Request.Count||o.Start.Pending>r.Request.Count{
    disposition,reason=ReconcileConflict,ReasonMismatch
   }
  }
  report.Entries=append(report.Entries,ReconcileEntry{r.Request.ID,r.HostID,r.Request.AgentID,e.Lifecycle.State,disposition,reason})
 }
 return report,nil
}
