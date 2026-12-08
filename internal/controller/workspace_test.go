package controller

import (
 "os"
 "path/filepath"
 "sync"
 "testing"
)

func TestFreshFixtureWorkspace(t *testing.T){
 dir:=t.TempDir()
 if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 w,err:=ReserveFreshFixtureWorkspace(dir)
 if err!=nil{t.Fatal(err)}
 path:=filepath.Join(dir,"controller.db")
 if w.DatabasePath()!=path{t.Fatal("wrong database path")}
 info,err:=os.Stat(path);if err!=nil||!info.Mode().IsRegular()||info.Size()!=0{t.Fatal("invalid empty database",err)}
 if other,err:=ReserveFreshFixtureWorkspace(dir);other!=nil||err!=ErrFixture{t.Fatal("second owner admitted")}
 if err=w.Close();err!=nil{t.Fatal(err)}
 if w.DatabasePath()!=""||w.Close()!=ErrFixture{t.Fatal("closed handle reused")}
 if _,err=os.Stat(filepath.Join(dir,"controller.owner"));err!=nil{t.Fatal("reservation removed")}
 if other,err:=ReserveFreshFixtureWorkspace(dir);other!=nil||err!=ErrFixture{t.Fatal("retained reservation reused")}
}

func TestFreshFixtureWorkspaceOccupied(t *testing.T){
 for _,name:=range []string{"controller.db","controller.db-wal","controller.db-shm","unrelated","controller.owner"}{
  t.Run(name,func(t *testing.T){
   dir:=t.TempDir();if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
   path:=filepath.Join(dir,name)
   if err:=os.WriteFile(path,[]byte("preserve"),0600);err!=nil{t.Fatal(err)}
   if w,err:=ReserveFreshFixtureWorkspace(dir);w!=nil||err!=ErrFixture{t.Fatal("occupied directory accepted")}
   got,err:=os.ReadFile(path);if err!=nil||string(got)!="preserve"{t.Fatal("existing file changed",err)}
  })
 }
 if w,err:=ReserveFreshFixtureWorkspace("relative");w!=nil||err!=ErrFixture{t.Fatal("relative path accepted")}
}

func TestFreshFixtureWorkspaceConcurrent(t *testing.T){
 dir:=t.TempDir();if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 var wg sync.WaitGroup
 results:=make(chan *FixtureWorkspace,16)
 for i:=0;i<16;i++{wg.Add(1);go func(){defer wg.Done();w,err:=ReserveFreshFixtureWorkspace(dir);if err==nil{results<-w}else if err!=ErrFixture{t.Error(err)}}()}
 wg.Wait();close(results)
 n:=0
 for w:=range results{n++;if err:=w.Close();err!=nil{t.Fatal(err)}}
 if n!=1{t.Fatal("expected one owner",n)}
}
