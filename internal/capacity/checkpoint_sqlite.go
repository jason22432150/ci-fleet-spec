package capacity

import (
 "bytes"
 "context"
 "database/sql"
 "errors"
 "encoding/json"
 "math"
)

// SQLiteCheckpointSchema is a single-generation, single-row snapshot
// contract. No destructive migration, implicit reset or runtime restore.
const SQLiteCheckpointSchema = `CREATE TABLE IF NOT EXISTS capacity_checkpoint_v1 (
 singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
 generation TEXT NOT NULL CHECK(length(generation) BETWEEN 1 AND 128),
 revision INTEGER NOT NULL CHECK(revision > 0),
 payload BLOB NOT NULL CHECK(length(payload) BETWEEN 1 AND 33554432)
)`

var ErrCheckpointStore=errors.New("capacity checkpoint storage unverified")
var ErrCheckpointCAS=errors.New("capacity checkpoint revision conflict")
var ErrCheckpointSuccessor=errors.New("capacity checkpoint successor denied")

type StoredCheckpoint struct{
 Revision int64
 Checkpoint Checkpoint
}

// SQLiteCheckpointStore takes a caller-owned database/sql connection pool.
// Driver, secure file creation, WAL, synchronous durability, schema
// provenance and single-controller ownership are integration requirements.
// DurableLedger is the offline persist-before-publish integration; direct
// Ledger methods remain in-memory only.
type SQLiteCheckpointStore struct{db *sql.DB}

func OpenSQLiteCheckpointStore(ctx context.Context,db *sql.DB)(*SQLiteCheckpointStore,error){
 if db==nil||ctx==nil||ctx.Err()!=nil{return nil,ErrCheckpointStore}
 if _,err:=db.ExecContext(ctx,SQLiteCheckpointSchema);err!=nil{return nil,ErrCheckpointStore}
 return &SQLiteCheckpointStore{db:db},nil
}

// validateCheckpointSuccessor assumes both snapshots passed independent
// validation. One durable revision permits at most one accounting mutation.
// Identical accounting (including a monotonic clock advance) is harmless.
// This is structural validation, not authentication of terminal evidence.
func validateCheckpointSuccessor(prior, next Checkpoint) error {
 if prior.Generation!=next.Generation || prior.Version!=next.Version || next.LastNow.Before(prior.LastNow) {
  return ErrCheckpointSuccessor
 }
 a,err:=json.Marshal(prior.Baseline);if err!=nil{return ErrCheckpointSuccessor}
 b,err:=json.Marshal(next.Baseline);if err!=nil||!bytes.Equal(a,b){return ErrCheckpointSuccessor}
 previous:=make(map[string]CheckpointEntry,len(prior.Entries))
 for _,entry:=range prior.Entries{previous[entry.Reservation.Request.ID]=entry}
 changes:=0
 for _,entry:=range next.Entries{
  id:=entry.Reservation.Request.ID
  old,ok:=previous[id]
  if !ok{
   if entry.Lifecycle.State!=Reserved || entry.Lifecycle.Revision!=1 ||
    entry.Reservation.CreatedAt.Before(prior.LastNow) ||
    !entry.Lifecycle.UpdatedAt.Equal(entry.Reservation.CreatedAt){return ErrCheckpointSuccessor}
   changes++
  }else{
   delete(previous,id)
   oldR,newR:=old.Reservation,entry.Reservation
   if !oldR.CreatedAt.Equal(newR.CreatedAt){return ErrCheckpointSuccessor}
   oldR.CreatedAt=newR.CreatedAt
   if oldR!=newR{return ErrCheckpointSuccessor}
   from,to:=old.Lifecycle,entry.Lifecycle
   if from.State!=to.State||from.Revision!=to.Revision||!from.UpdatedAt.Equal(to.UpdatedAt){
    if from.Revision==math.MaxUint64 || to.Revision!=from.Revision+1 ||
     !allowedLifecycleTransition(from.State,to.State) ||
     to.UpdatedAt.Before(prior.LastNow) || to.UpdatedAt.Before(from.UpdatedAt){return ErrCheckpointSuccessor}
    changes++
   }
  }
  if changes>1{return ErrCheckpointSuccessor}
 }
 if len(previous)!=0{return ErrCheckpointSuccessor}
 return nil
}

// Save uses one SQLite statement for compare-and-swap. Expected=0
// inserts only; later writes validate the predecessor and bind the UPDATE
// to its exact canonical payload, generation and revision. A concurrent
// change between read and UPDATE cannot bypass successor validation.
// A failed/ambiguous write is not permission to retry or start a runner.
func(s *SQLiteCheckpointStore)Save(ctx context.Context,expected int64,c Checkpoint)(int64,error){
 return s.saveBound(ctx,expected,c,nil)
}

// saveBound additionally binds a durable ledger write to its own last
// acknowledged checkpoint, not merely the row observed during Save.
func(s *SQLiteCheckpointStore)saveBound(ctx context.Context,expected int64,c Checkpoint,expectedPayload []byte)(int64,error){
 if s==nil||s.db==nil||ctx==nil||ctx.Err()!=nil||expected<0||expected==math.MaxInt64{return 0,ErrCheckpointStore}
 raw,err:=EncodeCheckpoint(c);if err!=nil{return 0,err}
 var res sql.Result
 next:=expected+1
 if expected==0{
  res,err=s.db.ExecContext(ctx,`INSERT INTO capacity_checkpoint_v1(singleton,generation,revision,payload) VALUES(1,?,?,?) ON CONFLICT(singleton) DO NOTHING`,c.Generation,next,raw)
 }else{
  prior,loadErr:=s.Load(ctx)
  if loadErr!=nil{return 0,loadErr}
  if prior.Revision!=expected||prior.Checkpoint.Generation!=c.Generation{return 0,ErrCheckpointCAS}
  // Decode the bytes we will actually write, eliminating time monotonic
  // components and binding checks to the persisted representation.
  candidate,decodeErr:=DecodeCheckpoint(raw);if decodeErr!=nil{return 0,decodeErr}
  predecessor,encodeErr:=EncodeCheckpoint(prior.Checkpoint);if encodeErr!=nil{return 0,ErrCheckpointStore}
  if expectedPayload!=nil&&!bytes.Equal(predecessor,expectedPayload){return 0,ErrCheckpointCAS}
  if err:=validateCheckpointSuccessor(prior.Checkpoint,candidate);err!=nil{return 0,err}
  res,err=s.db.ExecContext(ctx,`UPDATE capacity_checkpoint_v1 SET revision=?,payload=? WHERE singleton=1 AND generation=? AND revision=? AND payload=?`,next,raw,c.Generation,expected,predecessor)
 }
 if err!=nil{return 0,ErrCheckpointStore}
 n,err:=res.RowsAffected()
 if err!=nil||ctx.Err()!=nil{return 0,ErrCheckpointStore}
 if n==0{return 0,ErrCheckpointCAS}
 if n!=1{return 0,ErrCheckpointStore}
 return next,nil
}

func(s *SQLiteCheckpointStore)Load(ctx context.Context)(StoredCheckpoint,error){
 if s==nil||s.db==nil||ctx==nil||ctx.Err()!=nil{return StoredCheckpoint{},ErrCheckpointStore}
 var generation string;var revision,size int64;var raw []byte
 // CASE prevents a corrupt oversized row from materializing its payload.
 err:=s.db.QueryRowContext(ctx,`SELECT generation,revision,length(payload),CASE WHEN length(payload) BETWEEN 1 AND 33554432 THEN payload ELSE NULL END FROM capacity_checkpoint_v1 WHERE singleton=1`).Scan(&generation,&revision,&size,&raw)
 if err!=nil||revision<=0||size<=0||size>maxCheckpointBytes||int64(len(raw))!=size{return StoredCheckpoint{},ErrCheckpointStore}
 c,err:=DecodeCheckpoint(raw)
 if err!=nil||c.Generation!=generation||ctx.Err()!=nil{return StoredCheckpoint{},ErrCheckpointStore}
 return StoredCheckpoint{Revision:revision,Checkpoint:c},nil
}
