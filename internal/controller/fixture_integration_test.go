//go:build sqliteintegration && cgo

package controller

import (
 "context"
 "database/sql"
 "io"
 "net/url"
 "path/filepath"
 "runtime"
 "strings"
 "testing"
 "time"
 _ "github.com/mattn/go-sqlite3"
)
func fixtureDB(t *testing.T,path string)*sql.DB{
 t.Helper()
 p:=filepath.ToSlash(path);if runtime.GOOS=="windows"{p="/"+p}
 u:=url.URL{Scheme:"file",Path:p,RawQuery:"mode=rwc&_journal_mode=WAL&_synchronous=FULL&_busy_timeout=0"}
 db,e:=sql.Open("sqlite3",u.String());if e!=nil{t.Fatal(e)}
 db.SetMaxOpenConns(1);t.Cleanup(func(){db.Close()})
 if e=db.Ping();e!=nil{t.Fatal(e)}
 return db
}
type notifyWriter struct{ch chan string}
func(w notifyWriter)Write(p []byte)(int,error){w.ch<-string(p);return len(p),nil}
func waitRecord(t *testing.T,ch chan string,want string){t.Helper();select{case s:=<-ch:if !strings.Contains(s,want)||!strings.Contains(s,`"admission_allowed":false`){t.Fatal(s)};case <-time.After(5*time.Second):t.Fatal("fixture timeout")}}
func TestControllerFixtureReopenAndWriterDenial(t *testing.T){
 path:=filepath.Join(t.TempDir(),"fixture.db")
 db:=fixtureDB(t,path);peer:=fixtureDB(t,path)
 for i,want:=range []string{`"sessions":1`,`"sessions":2`}{
  ctx,cancel:=context.WithCancel(context.Background())
  records:=make(chan string,2);done:=make(chan error,1)
  go func(){done<-RunFixture(ctx,db,notifyWriter{records})}()
  waitRecord(t,records,want)
  other,stop:=context.WithTimeout(context.Background(),time.Second)
  err:=RunFixture(other,peer,io.Discard);stop()
  if err!=ErrFixture{cancel();t.Fatal("concurrent writer admitted",err)}
  cancel();waitRecord(t,records,"fixture_stopped_committed")
  if err:=<-done;err!=nil{t.Fatal(err)}
  if i==0{if err:=db.Close();err!=nil{t.Fatal(err)};db=fixtureDB(t,path)}
 }
 var n int
 if db.QueryRow("SELECT sessions FROM controller_fixture_v1").Scan(&n)!=nil||n!=2{t.Fatal("state not persisted")}
}
func TestControllerFixtureDeadlineRollsBack(t *testing.T){
 db:=fixtureDB(t,filepath.Join(t.TempDir(),"fixture.db"))
 ctx,cancel:=context.WithTimeout(context.Background(),100*time.Millisecond);defer cancel()
 if err:=RunFixture(ctx,db,io.Discard);err!=ErrFixture{t.Fatal(err)}
 var n int
 if db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name='controller_fixture_v1'").Scan(&n)!=nil||n!=0{t.Fatal("aborted transaction persisted")}
}
