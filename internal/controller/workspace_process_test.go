package controller

import (
 "bufio"
 "bytes"
 "context"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "testing"
 "time"
)

// Re-exec only the test binary. The parent owns the disposable directory.
// No production command, service, database or credential is involved.
func TestFreshFixtureWorkspaceProcessHelper(t *testing.T){
 if os.Getenv("CIFLEET_WORKSPACE_TEST_CHILD")!="1"{return}
 w,err:=ReserveFreshFixtureWorkspace(os.Getenv("CIFLEET_WORKSPACE_TEST_DIR"))
 if err!=nil{os.Exit(21)}
 if _,err=os.Stdout.WriteString("reserved\n");err!=nil{os.Exit(22)}
 var b [1]byte
 if _,err=io.ReadFull(os.Stdin,b[:]);err!=nil||b[0]!='S'{os.Exit(23)}
 if w.Close()!=nil{os.Exit(24)}
 os.Exit(0)
}

func workspaceChild(ctx context.Context,dir string)*exec.Cmd{
 cmd:=exec.CommandContext(ctx,os.Args[0],"-test.run=^TestFreshFixtureWorkspaceProcessHelper$")
 // Override the two fixture variables; do not pass application secrets.
 cmd.Env=append(os.Environ(),"CIFLEET_WORKSPACE_TEST_CHILD=1","CIFLEET_WORKSPACE_TEST_DIR="+dir)
 return cmd
}

func TestFreshFixtureWorkspaceProcessOwnership(t *testing.T){
 for _,forced:=range []bool{false,true}{
 name:="normal";if forced{name="forced"}
 t.Run(name,func(t *testing.T){
  dir:=t.TempDir();if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
  ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel()
  child:=workspaceChild(ctx,dir)
  in,err:=child.StdinPipe();if err!=nil{t.Fatal(err)}
  out,err:=child.StdoutPipe();if err!=nil{t.Fatal(err)}
  if err=child.Start();err!=nil{t.Fatal(err)}
  waited:=false
  defer func(){if !waited{_ = child.Process.Kill();_ = child.Wait()};_ = in.Close()}()
  ready:=make(chan string,1)
  go func(){line,_:=bufio.NewReader(io.LimitReader(out,128)).ReadString('\n');ready<-line}()
  select{case line:=<-ready:if line!="reserved\n"{t.Fatal("owner did not reserve")}
  case <-ctx.Done():t.Fatal("owner timeout")}
  ownerPath:=filepath.Join(dir,"controller.owner")
  dbPath:=filepath.Join(dir,"controller.db")
  original,err:=os.ReadFile(ownerPath);if err!=nil||string(original)!="cifleet-disposable-fixture-v1\n"{t.Fatal("invalid reservation",err)}
  checkDenied:=func(){
   t.Helper()
   contender:=workspaceChild(ctx,dir)
   raw,err:=contender.CombinedOutput()
   exit,ok:=err.(*exec.ExitError)
   if !ok||exit.ExitCode()!=21||len(raw)!=0{t.Fatal("contender not denied",err)}
   current,err:=os.ReadFile(ownerPath);if err!=nil||!bytes.Equal(original,current){t.Fatal("reservation changed",err)}
   info,err:=os.Stat(dbPath);if err!=nil||info.Size()!=0||!info.Mode().IsRegular(){t.Fatal("database changed",err)}
  }
  checkDenied()
  if forced{if err=child.Process.Kill();err!=nil{t.Fatal(err)}}else{if _,err=in.Write([]byte("S"));err!=nil{t.Fatal(err)}}
  _=in.Close()
  err=child.Wait();waited=true
  if forced{if err==nil{t.Fatal("forced child exited successfully")}}else if err!=nil{t.Fatal(err)}
  checkDenied()
 })
 }
}
