package capacity

import (
 "context"
 "database/sql"
 "errors"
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

type StoredCheckpoint struct{
 Revision int64
 Checkpoint Checkpoint
}

// SQLiteCheckpointStore takes a caller-owned database/sql connection pool.
// Driver, secure file creation, WAL, synchronous durability, schema
// provenance and single-controller ownership are integration requirements.
// This API is not yet wired to Ledger.Reserve or AdvanceLifecycle.
type SQLiteCheckpointStore struct{db *sql.DB}

func OpenSQLiteCheckpointStore(ctx context.Context,db *sql.DB)(*SQLiteCheckpointStore,error){
 if db==nil||ctx.Err()!=nil{return nil,ErrCheckpointStore}
 if _,err:=db.ExecContext(ctx,SQLiteCheckpointSchema);err!=nil{return nil,ErrCheckpointStore}
 return &SQLiteCheckpointStore{db:db},nil
}

// Save uses one SQLite statement for compare-and-swap. Expected=0
// inserts only; later writes must match the same generation and revision.
// A failed/ambiguous write is not permission to retry or start a runner.
func(s *SQLiteCheckpointStore)Save(ctx context.Context,expected int64,c Checkpoint)(int64,error){
 if s==nil||s.db==nil||ctx.Err()!=nil||expected<0||expected==math.MaxInt64{return 0,ErrCheckpointStore}
 raw,err:=EncodeCheckpoint(c);if err!=nil{return 0,err}
 var res sql.Result
 next:=expected+1
 if expected==0{
  res,err=s.db.ExecContext(ctx,`INSERT INTO capacity_checkpoint_v1(singleton,generation,revision,payload) VALUES(1,?,?,?) ON CONFLICT(singleton) DO NOTHING`,c.Generation,next,raw)
 }else{
  res,err=s.db.ExecContext(ctx,`UPDATE capacity_checkpoint_v1 SET revision=?,payload=? WHERE singleton=1 AND generation=? AND revision=?`,next,raw,c.Generation,expected)
 }
 if err!=nil{return 0,ErrCheckpointStore}
 n,err:=res.RowsAffected()
 if err!=nil||ctx.Err()!=nil{return 0,ErrCheckpointStore}
 if n==0{return 0,ErrCheckpointCAS}
 if n!=1{return 0,ErrCheckpointStore}
 return next,nil
}

func(s *SQLiteCheckpointStore)Load(ctx context.Context)(StoredCheckpoint,error){
 if s==nil||s.db==nil||ctx.Err()!=nil{return StoredCheckpoint{},ErrCheckpointStore}
 var generation string;var revision,size int64;var raw []byte
 // CASE prevents a corrupt oversized row from materializing its payload.
 err:=s.db.QueryRowContext(ctx,`SELECT generation,revision,length(payload),CASE WHEN length(payload) BETWEEN 1 AND 33554432 THEN payload ELSE NULL END FROM capacity_checkpoint_v1 WHERE singleton=1`).Scan(&generation,&revision,&size,&raw)
 if err!=nil||revision<=0||size<=0||size>maxCheckpointBytes||int64(len(raw))!=size{return StoredCheckpoint{},ErrCheckpointStore}
 c,err:=DecodeCheckpoint(raw)
 if err!=nil||c.Generation!=generation||ctx.Err()!=nil{return StoredCheckpoint{},ErrCheckpointStore}
 return StoredCheckpoint{Revision:revision,Checkpoint:c},nil
}
