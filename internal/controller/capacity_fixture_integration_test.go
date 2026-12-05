//go:build sqliteintegration && cgo

package controller

import (
 "context"
 "database/sql"
 "encoding/json"
 "net/url"
 "os"
 "path/filepath"
 "runtime"
 "testing"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/capacity"
)

func TestControllerFixtureCapacityLifecycle(t *testing.T){
 dir:=t.TempDir();if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 ctx,cancel:=context.WithCancel(context.Background());defer cancel()
 records:=make(chan string,2);done:=make(chan error,1)
 go func(){done<-RunFreshCapacityFixture(ctx,dir,notifyWriter{records})}()
 expect:=func(phase string,revision int){
  t.Helper()
  select{case raw:=<-records:
   var got shortFixtureRecord
   if json.Unmarshal([]byte(raw),&got)!=nil||got!=(shortFixtureRecord{Phase:phase,Revision:revision,CheckpointRevision:3,ReservationRecords:2}){t.Fatal("unexpected aggregate record")}
  case <-time.After(10*time.Second):t.Fatal("record timeout")}
 }
 expect("fixture_waiting_committed",1)
 readShortFixture(t,dir,1,"waiting")
 cancel()
 expect("fixture_stopped_committed",2)
 select{case err:=<-done:if err!=nil{t.Fatal(err)};case <-time.After(10*time.Second):t.Fatal("stop timeout")}
 readShortFixture(t,dir,2,"stopped")
 p:=filepath.ToSlash(filepath.Join(dir,"controller.db"));if runtime.GOOS=="windows"{p="/"+p}
 u:=url.URL{Scheme:"file",Path:p,RawQuery:"mode=rw&_busy_timeout=0"}
 db,err:=sql.Open("sqlite3",u.String());if err!=nil{t.Fatal(err)};defer db.Close()
 check,stop:=context.WithTimeout(context.Background(),5*time.Second);defer stop()
 store,err:=capacity.OpenSQLiteCheckpointStore(check,db);if err!=nil{t.Fatal(err)}
 cp,err:=store.Load(check);if err!=nil||cp.Revision!=3||len(cp.Checkpoint.Entries)!=2{t.Fatal("checkpoint lost",err)}
 budget,err:=capacity.InspectCheckpoint(cp.Checkpoint)
 if err!=nil||len(budget.Hosts)!=1||budget.Hosts[0].Budget.Slots!=0{t.Fatal("shared host accounting",err)}
 if _,err=capacity.NewDurableLedger(check,store,fixedCapacityFixture(time.Now()),fixtureGeneration);err==nil{t.Fatal("existing checkpoint adopted")}
}
