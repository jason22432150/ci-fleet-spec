package poc

import (
 "bytes"
 "strings"
 "testing"
)
func TestNativeJobReport(t *testing.T){
 b:=NativeJobBinding{RepositoryID:appSandboxID,SetID:7,RunID:99,RequestID:42,RunnerID:5,Label:"ci-fleet-p00-job-0123456789abcdef01234567",Commit:strings.Repeat("a",40),Stage:"p00-job-stage.Abc12345",ListenerSHA:strings.Repeat("b",64)}
 s:=NativeJobStarted{Intent:NativeJobIntent{Protocol:NativeBoundJobProtocol,Binding:b,SupervisorPID:100,SupervisorPGID:100},ChildPID:101}
 for _,name:=range []string{"success","nonzero","empty","no exit","reversed","duplicate","truncated","trailing","oversize","wrong PID","wrong binding","wrong exit child","unknown field","duplicate field"}{t.Run(name,func(t *testing.T){
  e:=NativeJobExited{Start:s,Process:JobProcessEvidence{Started:true,Exited:true,ExitZero:name!="nonzero"}}
  if name=="wrong exit child"{e.Start.ChildPID++}
  var start,end bytes.Buffer
  if WriteNativeJobStart(&start,s)!=nil || WriteNativeJobExit(&end,e)!=nil{t.Fatal("fixture write")}
  a,z:=start.String(),end.String()
  expected,pid:=b,100
  switch name{
  case "empty":a="";z=""
  case "no exit":z=""
  case "reversed":a,z=z,a
  case "duplicate":z=a+z
  case "truncated":z=z[:len(z)-1]
  case "trailing":z+="\n"
  case "oversize":a=strings.Repeat("x",2048)+"\n"
  case "wrong PID":pid++
  case "wrong binding":expected.RunID++
  case "unknown field":a=strings.Replace(a,"{\"intent\":","{\"extra\":true,\"intent\":",1)
  case "duplicate field":a=strings.Replace(a,"\"child_pid\":101","\"child_pid\":101,\"child_pid\":101",1)
  }
  got,err:=ReadNativeJobReport(strings.NewReader(a+z),expected,pid)
  want:=name=="success" || name=="nonzero"
  if (err==nil)!=want || (want && got!=e) || (!want && got!=(NativeJobExited{})){t.Fatal("unexpected report validation")}
 })}
}
