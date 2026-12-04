package capacity

import (
 "bytes"
 "context"
 "crypto/sha256"
 "database/sql"
 "encoding/hex"
 "errors"
 "sort"
 "time"
)

var ErrRecoveryUnverified = errors.New("capacity recovery snapshot unverified")

type RecoveryRelation string

const (
 RecoveryUnanchored RecoveryRelation = "unanchored"
 RecoveryExact RecoveryRelation = "exact_acknowledged_snapshot"
 RecoveryOneAhead RecoveryRelation = "possible_unacknowledged_commit"
 RecoveryRollback RecoveryRelation = "revision_rollback"
 RecoveryDivergent RecoveryRelation = "divergent_snapshot"
 RecoveryGap RecoveryRelation = "revision_gap"
)

type RecoveryAction string

const (
 RecoveryHold RecoveryAction = "hold_and_reconcile"
 RecoveryQuarantine RecoveryAction = "retain_quarantine"
 RecoveryReverifyReleased RecoveryAction = "retain_tombstone_and_reverify"
)

// RecoveryEntry is a historical record and a review instruction, not a
// verified observation of a live runner or a command to start/stop one.
type RecoveryEntry struct {
 Reservation Reservation
 Lifecycle Lifecycle
 Action RecoveryAction
}

type RecoveryReport struct {
 Generation string
 Revision int64
 PayloadSHA256 string
 LastNow time.Time
 Relation RecoveryRelation
 Entries []RecoveryEntry
 // Always false in this inspection-only phase. Even an exact anchor
 // cannot establish external process absence or exclusive ownership.
 AdmissionAllowed bool
}

// DurableLedger starts at revision 1 with no entries, and writes once
// for each new reservation and each lifecycle transition. Replays and
// rejected candidates do not write. The generic SQLite store also allows
// other valid snapshots, which are not necessarily durable-ledger history.
func recoveryPayload(s StoredCheckpoint,now time.Time)([]byte,error){
 if now.IsZero()||s.Revision<=0||s.Checkpoint.LastNow.After(now){return nil,ErrRecoveryUnverified}
 raw,err:=EncodeCheckpoint(s.Checkpoint);if err!=nil{return nil,ErrRecoveryUnverified}
 // At most 65536 entries, each revision <=7 after validation.
 want:=int64(1)
 for _,e:=range s.Checkpoint.Entries{want+=int64(e.Lifecycle.Revision)}
 if s.Revision!=want{return nil,ErrRecoveryUnverified}
 return raw,nil
}

// InspectRecovery compares a durable snapshot with an optional externally
// retained last acknowledged snapshot. The caller must establish the
// anchor's provenance; a matching digest is NOT authentication. An
// absent anchor remains unanchored, including an empty database snapshot.
// This function cannot authorize admission, restore a ledger, release
// capacity, or prove that any job actually stopped.
func InspectRecovery(current StoredCheckpoint,expectedGeneration string,now time.Time,anchor *StoredCheckpoint)(RecoveryReport,error){
 if !validText(expectedGeneration)||current.Checkpoint.Generation!=expectedGeneration{return RecoveryReport{},ErrRecoveryUnverified}
 raw,err:=recoveryPayload(current,now);if err!=nil{return RecoveryReport{},err}
 relation:=RecoveryUnanchored
 if anchor!=nil{
  if anchor.Checkpoint.Generation!=expectedGeneration{return RecoveryReport{},ErrRecoveryUnverified}
  previous,err:=recoveryPayload(*anchor,now);if err!=nil{return RecoveryReport{},err}
  switch{
  case current.Revision<anchor.Revision:
   relation=RecoveryRollback
  case current.Revision==anchor.Revision:
   relation=RecoveryDivergent
   if bytes.Equal(previous,raw){relation=RecoveryExact}
  case current.Revision-anchor.Revision==1:
   relation=RecoveryDivergent
   if validateCheckpointSuccessor(anchor.Checkpoint,current.Checkpoint)==nil{relation=RecoveryOneAhead}
  default:
   relation=RecoveryGap
  }
 }
 digest:=sha256.Sum256(raw)
 report:=RecoveryReport{Generation:expectedGeneration,Revision:current.Revision,PayloadSHA256:hex.EncodeToString(digest[:]),
  LastNow:current.Checkpoint.LastNow,Relation:relation,Entries:make([]RecoveryEntry,0,len(current.Checkpoint.Entries))}
 for _,e:=range current.Checkpoint.Entries{
  action:=RecoveryHold
  switch e.Lifecycle.State{
  case Quarantined:action=RecoveryQuarantine
  case Released:action=RecoveryReverifyReleased
  }
  report.Entries=append(report.Entries,RecoveryEntry{e.Reservation,e.Lifecycle,action})
 }
 sort.Slice(report.Entries,func(i,j int)bool{return report.Entries[i].Reservation.Request.ID<report.Entries[j].Reservation.Request.ID})
 return report,nil
}

// InspectSQLiteRecovery performs only the existing bounded SELECT. It
// never calls OpenSQLiteCheckpointStore (which creates the schema), and
// does not initialize, repair, migrate, delete or write any row. Caller
// owns the DB connection; use a read-only DSN for physical read-only
// access. Missing schema/row is an error, not a fresh-start signal.
func InspectSQLiteRecovery(ctx context.Context,db *sql.DB,expectedGeneration string,now time.Time,anchor *StoredCheckpoint)(RecoveryReport,error){
 if ctx==nil||ctx.Err()!=nil||db==nil{return RecoveryReport{},ErrRecoveryUnverified}
 current,err:=(&SQLiteCheckpointStore{db:db}).Load(ctx)
 if err!=nil{return RecoveryReport{},err}
 report,err:=InspectRecovery(current,expectedGeneration,now,anchor)
 if err!=nil{return RecoveryReport{},err}
 if ctx.Err()!=nil{return RecoveryReport{},ErrRecoveryUnverified}
 return report,nil
}
