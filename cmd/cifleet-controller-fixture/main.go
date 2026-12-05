//go:build sqliteintegration && cgo

// Disposable hosted-only controller process, not a production daemon.
package main

import (
 "context"
 "io"
 "database/sql"
 "fmt"
 "net/url"
 "os"
 "os/signal"
 "path/filepath"
 "runtime"
 "syscall"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/controller"
 _ "github.com/mattn/go-sqlite3"
)

func main(){
 if err:=run();err!=nil{fmt.Fprintln(os.Stderr,"controller fixture unavailable");os.Exit(1)}
}
func run()error{
 // No user-selected database path. Only a harness-provided disposable
 // directory. CI flags are accidental-use guards, not authentication.
 if os.Getenv("CI")!="true"||os.Getenv("GITHUB_ACTIONS")!="true"||(len(os.Args)!=1&&(len(os.Args)!=2||(os.Args[1]!="--fresh-short"&&os.Args[1]!="--fresh-capacity"))){return controller.ErrFixture}
 dir:=os.Getenv("CIFLEET_CONTROLLER_FIXTURE_DIR")
 if !filepath.IsAbs(dir)||filepath.Base(dir)== "."||filepath.Clean(dir)!=dir{return controller.ErrFixture}
 info,err:=os.Lstat(dir);if err!=nil||!info.IsDir()||info.Mode()&os.ModeSymlink!=0{return controller.ErrFixture}
 if len(os.Args)==2{return runFreshShort(dir)}
 // This is a trusted hosted fixture path, not a secure production opener.
 path:=filepath.Join(dir,"controller-fixture.db")
 if i,e:=os.Lstat(path);e==nil{if !i.Mode().IsRegular(){return controller.ErrFixture}}else if !os.IsNotExist(e){return controller.ErrFixture}
 p:=filepath.ToSlash(path);if runtime.GOOS=="windows"{p="/"+p}
 u:=url.URL{Scheme:"file",Path:p,RawQuery:"mode=rwc&_journal_mode=WAL&_synchronous=FULL&_busy_timeout=0"}
 db,err:=sql.Open("sqlite3",u.String());if err!=nil{return controller.ErrFixture};defer db.Close()
 db.SetMaxOpenConns(1)
 check,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
 var journal string;var syncMode int
 if db.QueryRowContext(check,"PRAGMA journal_mode").Scan(&journal)!=nil||journal!="wal"||db.QueryRowContext(check,"PRAGMA synchronous").Scan(&syncMode)!=nil||syncMode!=2{return controller.ErrFixture}
 ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM);defer stop()
 // Bound abandoned fixture lifetime; deadline aborts rather than commits.
 ctx,deadline:=context.WithTimeout(ctx,30*time.Second);defer deadline()
 // A fixed one-byte stop frame followed by EOF is a portable test-only
 // control channel. EOF alone or malformed input must not commit.
 // Signal cancellation remains available for the existing POSIX fixture.
 go func(){
  var frame [2]byte
  n,err:=io.ReadFull(os.Stdin,frame[:])
  if n==1&&err==io.ErrUnexpectedEOF&&frame[0]=='S'{stop()}
 }()
 return controller.RunFixture(ctx,db,os.Stdout)
}

func runFreshShort(dir string)error{
 ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM);defer stop()
 ctx,deadline:=context.WithTimeout(ctx,30*time.Second);defer deadline()
 go func(){
  var frame [2]byte
  n,err:=io.ReadFull(os.Stdin,frame[:])
  if n==1&&err==io.ErrUnexpectedEOF&&frame[0]=='S'{stop()}
 }()
 if os.Args[1]=="--fresh-capacity"{return controller.RunFreshCapacityFixture(ctx,dir,os.Stdout)}
 return controller.RunFreshShortFixture(ctx,dir,os.Stdout)
}
