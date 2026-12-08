//go:build sqliteintegration && cgo

package controller

import (
 "context"
 "database/sql"
 "net/url"
 "os"
 "path/filepath"
 "runtime"
 "strings"
 "testing"
 "time"
)

func readShortFixture(t *testing.T,dir string,revision int,phase string){
 t.Helper()
 p:=filepath.ToSlash(filepath.Join(dir,"controller.db"));if runtime.GOOS=="windows"{p="/"+p}
 u:=url.URL{Scheme:"file",Path:p,RawQuery:"mode=rw&_busy_timeout=0"}
 db,err:=sql.Open("sqlite3",u.String());if err!=nil{t.Fatal(err)}
 defer db.Close()
 ctx,cancel:=context.WithTimeout(context.Background(),3*time.Second);defer cancel()
 // BEGIN IMMEDIATE succeeds only if the waiting controller is not
 // holding a SQLite writer transaction. Roll back without mutation.
 conn,err:=db.Conn(ctx);if err!=nil{t.Fatal(err)};defer conn.Close()
 if _,err=conn.ExecContext(ctx,"BEGIN IMMEDIATE");err!=nil{t.Fatal("writer transaction retained",err)}
 defer conn.ExecContext(context.Background(),"ROLLBACK")
 var got int;var state string
 if err=conn.QueryRowContext(ctx,"SELECT revision,phase FROM controller_state_v1 WHERE singleton=1").Scan(&got,&state);err!=nil||got!=revision||state!=phase{t.Fatal("unexpected persisted state",got,state,err)}
}
func TestControllerFixtureShortLifecycle(t *testing.T){
 for _,normal:=range []bool{true,false}{
 name:="stop";if !normal{name="deadline"}
 t.Run(name,func(t *testing.T){
 dir:=t.TempDir();if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 var ctx context.Context;var cancel context.CancelFunc
 if normal{ctx,cancel=context.WithCancel(context.Background())}else{ctx,cancel=context.WithTimeout(context.Background(),2*time.Second)}
 defer cancel()
 records:=make(chan string,2);done:=make(chan error,1)
 go func(){done<-RunFreshShortFixture(ctx,dir,notifyWriter{records})}()
 select{case s:=<-records:if !strings.Contains(s,`"phase":"fixture_waiting_committed"`)||!strings.Contains(s,`"revision":1`)||!strings.Contains(s,`"admission_allowed":false`){t.Fatal(s)}
 case <-time.After(5*time.Second):t.Fatal("waiting timeout")}
 readShortFixture(t,dir,1,"waiting")
 if w,err:=ReserveFreshFixtureWorkspace(dir);w!=nil||err!=ErrFixture{t.Fatal("second reservation")}
 if normal{cancel()}
 select{case err:=<-done:if normal&&err!=nil||!normal&&err!=ErrFixture{t.Fatal(err)}
 case <-time.After(6*time.Second):t.Fatal("stop timeout")}
 if normal{select{case s:=<-records:if !strings.Contains(s,`"revision":2`){t.Fatal(s)};default:t.Fatal("missing stopped record")};readShortFixture(t,dir,2,"stopped")}else{readShortFixture(t,dir,1,"waiting")}
 if w,err:=ReserveFreshFixtureWorkspace(dir);w!=nil||err!=ErrFixture{t.Fatal("retained reservation bypass")}
 })
 }
}
