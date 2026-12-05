// Package controller provides a disposable credential-free controller
// fixture. It does not own production state or authorize Runner actions.
package controller

import (
 "context"
 "database/sql"
 "errors"
 "io"
 "encoding/json"
 "math"
)

var ErrFixture = errors.New("controller fixture unavailable")

// RunFixture holds an SQLite write transaction for the lifetime of a
// foreground session. Startup count commits only on orderly cancellation.
// A second writer is denied by SQLite, not an in-memory flag.
// The caller owns a dedicated disposable database, never a production DB.
func RunFixture(ctx context.Context, db *sql.DB, out io.Writer) error {
 if ctx==nil||ctx.Err()!=nil||db==nil||out==nil{return ErrFixture}
 conn,err:=db.Conn(ctx);if err!=nil{return ErrFixture}
 defer conn.Close()
 // Use explicit SQL on the same pinned connection. The driver must
 // provide a zero busy timeout for immediate contention denial.
 var timeout int
 if conn.QueryRowContext(ctx,"PRAGMA busy_timeout").Scan(&timeout)!=nil||timeout!=0{return ErrFixture}
 if _,err=conn.ExecContext(ctx,"BEGIN IMMEDIATE");err!=nil{return ErrFixture}
 committed:=false
 defer func(){if !committed{_,_=conn.ExecContext(context.Background(),"ROLLBACK")}}()
 if _,err=conn.ExecContext(ctx,"CREATE TABLE IF NOT EXISTS controller_fixture_v1 (singleton INTEGER PRIMARY KEY CHECK(singleton=1), sessions INTEGER NOT NULL CHECK(sessions>0))");err!=nil{return ErrFixture}
 var count int64
 err=conn.QueryRowContext(ctx,"SELECT sessions FROM controller_fixture_v1 WHERE singleton=1").Scan(&count)
 switch {
 case errors.Is(err,sql.ErrNoRows):
  count=1
  _,err=conn.ExecContext(ctx,"INSERT INTO controller_fixture_v1(singleton,sessions) VALUES(1,1)")
 case err==nil && count>0 && count<math.MaxInt64:
  count++
  _,err=conn.ExecContext(ctx,"UPDATE controller_fixture_v1 SET sessions=? WHERE singleton=1",count)
 default:return ErrFixture
 }
 if err!=nil||ctx.Err()!=nil{return ErrFixture}
 type record struct {
  Phase string `json:"phase"`
  Sessions int64 `json:"sessions"`
  LiveReady bool `json:"live_ready"`
  AdmissionAllowed bool `json:"admission_allowed"`
 }
 enc:=json.NewEncoder(out)
 if enc.Encode(record{Phase:"fixture_waiting_uncommitted",Sessions:count})!=nil{return ErrFixture}
 <-ctx.Done()
 if !errors.Is(ctx.Err(),context.Canceled){return ErrFixture}
 if _,err=conn.ExecContext(context.Background(),"COMMIT");err!=nil{return ErrFixture}
 committed=true
 if enc.Encode(record{Phase:"fixture_stopped_committed",Sessions:count})!=nil{return ErrFixture}
 return nil
}
