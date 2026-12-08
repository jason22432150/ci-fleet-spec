//go:build sqliteintegration && cgo

package controller

import (
 "context"
 "database/sql"
 "net/url"
 "os"
 "path/filepath"
 "runtime"
 "testing"
 "time"
 _ "github.com/mattn/go-sqlite3"
)

// Real SQLite short transactions inside a separately reserved workspace.
// No production database or existing arbitrary schema is opened.
func TestControllerFixtureFreshWorkspaceSQLite(t *testing.T){
 dir:=t.TempDir()
 // Normalize only our disposable directory; never relax the opener policy.
 if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 info,err:=os.Lstat(dir);if err!=nil{t.Fatal(err)}
 if !fixturePrivateDirectory(info){t.Fatal("fixture directory permission setup failed")}
 w,err:=ReserveFreshFixtureWorkspace(dir);if err!=nil{t.Fatal(err)}
 defer func(){if err:=w.Close();err!=nil{t.Error(err)}}()
 p:=filepath.ToSlash(w.DatabasePath());if runtime.GOOS=="windows"{p="/"+p}
 u:=url.URL{Scheme:"file",Path:p,RawQuery:"mode=rw&_journal_mode=WAL&_synchronous=FULL&_busy_timeout=0"}
 db,err:=sql.Open("sqlite3",u.String());if err!=nil{t.Fatal(err)}
 defer db.Close()
 db.SetMaxOpenConns(1)
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
 var mode string;var syncMode int
 if db.QueryRowContext(ctx,"PRAGMA journal_mode").Scan(&mode)!=nil||mode!="wal"||db.QueryRowContext(ctx,"PRAGMA synchronous").Scan(&syncMode)!=nil||syncMode!=2{t.Fatal("pragma policy")}
 if _,err=db.ExecContext(ctx,"CREATE TABLE fixture_state (n INTEGER NOT NULL)");err!=nil{t.Fatal(err)}
 for i:=1;i<=2;i++{
  tx,err:=db.BeginTx(ctx,nil);if err!=nil{t.Fatal(err)}
  if _,err=tx.ExecContext(ctx,"INSERT INTO fixture_state(n) VALUES(?)",i);err!=nil{_ = tx.Rollback();t.Fatal(err)}
  if err=tx.Commit();err!=nil{t.Fatal(err)}
 }
 var n int
 if db.QueryRowContext(ctx,"SELECT sum(n) FROM fixture_state").Scan(&n)!=nil||n!=3{t.Fatal("short transactions")}
 if err=db.Close();err!=nil{t.Fatal(err)}
 db2,err:=sql.Open("sqlite3",u.String());if err!=nil{t.Fatal(err)}
 defer db2.Close()
 if db2.QueryRowContext(ctx,"SELECT sum(n) FROM fixture_state").Scan(&n)!=nil||n!=3{t.Fatal("reopen lost state")}
}
