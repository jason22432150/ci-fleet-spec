//go:build sqliteintegration && cgo

package controller

import (
 "context"
 "database/sql"
 "encoding/json"
 "errors"
 "io"
 "net/url"
 "path/filepath"
 "runtime"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/capacity"

 _ "github.com/mattn/go-sqlite3"
)

type shortFixtureRecord struct {
 Phase string `json:"phase"`
 Revision int `json:"revision"`
 LiveReady bool `json:"live_ready"`
 AdmissionAllowed bool `json:"admission_allowed"`
 CheckpointRevision int64 `json:"checkpoint_revision,omitempty"`
 ReservationRecords int `json:"reservation_records,omitempty"`
}

// RunFreshShortFixture binds a one-shot cooperative workspace reservation
// to a real SQLite lifecycle. The waiting record is committed before
// publication. No write transaction remains open while waiting.
// Caller owns a disposable directory and all ancestors, not production data.
func RunFreshShortFixture(ctx context.Context,dir string,out io.Writer)error{
 return runFreshShortFixture(ctx,dir,out,false)
}

// RunFreshCapacityFixture is a distinct disposable synthetic mode.
func RunFreshCapacityFixture(ctx context.Context,dir string,out io.Writer)error{
 return runFreshShortFixture(ctx,dir,out,true)
}

func runFreshShortFixture(ctx context.Context,dir string,out io.Writer,withCapacity bool)error{
 if ctx==nil||ctx.Err()!=nil||out==nil{return ErrFixture}
 w,err:=ReserveFreshFixtureWorkspace(dir);if err!=nil{return ErrFixture}
 defer w.Close()
 p:=filepath.ToSlash(w.DatabasePath());if runtime.GOOS=="windows"{p="/"+p}
 u:=url.URL{Scheme:"file",Path:p,RawQuery:"mode=rw&_journal_mode=WAL&_synchronous=FULL&_busy_timeout=0"}
 db,err:=sql.Open("sqlite3",u.String());if err!=nil{return ErrFixture}
 defer db.Close()
 db.SetMaxOpenConns(1)
 check,cancel:=context.WithTimeout(ctx,5*time.Second)
 var journal string;var syncMode,timeout int
 ok:=db.QueryRowContext(check,"PRAGMA journal_mode").Scan(&journal)==nil&&journal=="wal"&&db.QueryRowContext(check,"PRAGMA synchronous").Scan(&syncMode)==nil&&syncMode==2&&db.QueryRowContext(check,"PRAGMA busy_timeout").Scan(&timeout)==nil&&timeout==0
 cancel()
 if !ok{return ErrFixture}
 var ledger *capacity.DurableLedger
 var checkpointRevision int64
 var reservationRecords int
 if withCapacity{
  ledger,err=initializeCapacityFixture(ctx,db);if err!=nil{return err}
  s,e:=capacityFixtureStatus(ctx,ledger);if e!=nil{return e}
  checkpointRevision=s.Revision;reservationRecords=s.ReservationRecords
 }
 if err=commitShortFixture(ctx,db,false);err!=nil{return err}
 enc:=json.NewEncoder(out)
 if enc.Encode(shortFixtureRecord{Phase:"fixture_waiting_committed",Revision:1,CheckpointRevision:checkpointRevision,ReservationRecords:reservationRecords})!=nil{return ErrFixture}
 <-ctx.Done()
 if !errors.Is(ctx.Err(),context.Canceled){return ErrFixture}
 // Cancellation is the test stop convention. A new bounded context
 // allows recording the stop without reusing the canceled wait context.
 stop,done:=context.WithTimeout(context.Background(),5*time.Second);defer done()
 if withCapacity{
  if _,err=capacityFixtureStatus(stop,ledger);err!=nil{return err}
 }
 if err=commitShortFixture(stop,db,true);err!=nil{return err}
 if err=db.Close();err!=nil{return ErrFixture}
 if err=w.Close();err!=nil{return ErrFixture}
 if enc.Encode(shortFixtureRecord{Phase:"fixture_stopped_committed",Revision:2,CheckpointRevision:checkpointRevision,ReservationRecords:reservationRecords})!=nil{return ErrFixture}
 return nil
}

func commitShortFixture(ctx context.Context,db *sql.DB,stopped bool)error{
 ctx,cancel:=context.WithTimeout(ctx,5*time.Second);defer cancel()
 tx,err:=db.BeginTx(ctx,nil);if err!=nil{return ErrFixture}
 defer tx.Rollback()
 if !stopped{
  if _,err=tx.ExecContext(ctx,"CREATE TABLE controller_state_v1 (singleton INTEGER PRIMARY KEY CHECK(singleton=1), revision INTEGER NOT NULL, phase TEXT NOT NULL, CHECK((revision=1 AND phase='waiting') OR (revision=2 AND phase='stopped')))");err!=nil{return ErrFixture}
  if _,err=tx.ExecContext(ctx,"INSERT INTO controller_state_v1 VALUES(1,1,'waiting')");err!=nil{return ErrFixture}
 }else{
  res,e:=tx.ExecContext(ctx,"UPDATE controller_state_v1 SET revision=2,phase='stopped' WHERE singleton=1 AND revision=1 AND phase='waiting'")
  if e!=nil{return ErrFixture}
  n,e:=res.RowsAffected();if e!=nil||n!=1{return ErrFixture}
 }
 if err=tx.Commit();err!=nil{return ErrFixture}
 return nil
}
