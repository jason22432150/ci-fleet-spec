package poc

import (
 "errors"
 "io"
 "strings"
 "testing"
 "time"
)

func TestNativeReportStreamingStart(t *testing.T){
 b:=NativeJobBinding{RepositoryID:appSandboxID,SetID:7,RunID:99,RequestID:42,RunnerID:5,Label:"ci-fleet-p00-job-0123456789abcdef01234567",Commit:strings.Repeat("a",40),Stage:"p00-job-stage.Abc12345",ListenerSHA:strings.Repeat("b",64)}
 s:=NativeJobStarted{Intent:NativeJobIntent{Protocol:NativeBoundJobProtocol,Binding:b,SupervisorPID:100,SupervisorPGID:100},ChildPID:101}
 for _,mode:=range []string{"success","callback denied","wrong PID","missing exit"}{t.Run(mode,func(t *testing.T){
  rd,wr:=io.Pipe();defer rd.Close();defer wr.Close()
  seen:=make(chan NativeJobStarted,1);done:=make(chan error,1)
  pid:=100;if mode=="wrong PID"{pid++}
  go func(){
   _,err:=ReadNativeJobReportStreaming(rd,b,pid,func(got NativeJobStarted)error{
    seen<-got
    if mode=="callback denied"{return errors.New("denied")}
    return nil
   });done<-err
  }()
  if WriteNativeJobStart(wr,s)!=nil{t.Fatal("start write")}
  if mode=="wrong PID"{
   select{case err:=<-done:if err==nil{t.Fatal("wrong PID accepted")};case <-time.After(5*time.Second):t.Fatal("timeout")}
   select{case <-seen:t.Fatal("invalid start callback");default:};return
  }
  select{case got:=<-seen:if got!=s{t.Fatal("start mismatch")};case <-time.After(5*time.Second):t.Fatal("start waited for exit")}
  if mode=="success"{
   if WriteNativeJobExit(wr,NativeJobExited{Start:s,Process:JobProcessEvidence{Started:true,Exited:true,ExitZero:true}})!=nil{t.Fatal("exit write")}
  }
  _=wr.Close()
  select{case err:=<-done:if (err==nil)!=(mode=="success"){t.Fatal("unexpected result")};case <-time.After(5*time.Second):t.Fatal("timeout")}
 })}
}
