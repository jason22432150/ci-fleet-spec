package poc

import (
 "strings"
 "testing"
)
func TestNativeLaunchWire(t *testing.T){
 b:=NativeJobBinding{RepositoryID:appSandboxID,SetID:7,RunID:99,RequestID:42,RunnerID:5,Label:"ci-fleet-p00-job-0123456789abcdef01234567",Commit:strings.Repeat("a",40),Stage:"p00-job-stage.Abc12345",ListenerSHA:strings.Repeat("b",64)}
 for _,name:=range []string{"valid","wrong mode","extra argument","missing argument","wrong path","legacy path","traversal","duplicate","unknown","whitespace","oversize"}{t.Run("args/"+name,func(t *testing.T){
  args,err:=NativeSupervisorLaunchArgs(b);if err!=nil{t.Fatal(err)}
  if args[1]!=NativeSupervisorRuntimeRoot+"/"+b.Stage{t.Fatal("protected path missing")}
  switch name{
  case "wrong mode":args[0]="-other"
  case "extra argument":args=append(args,"extra")
  case "missing argument":args=args[:2]
  case "wrong path":args[1]="/tmp/"+b.Stage
  case "legacy path":args[1]=NativeRunnerHome+"/"+b.Stage
  case "traversal":args[1]=NativeSupervisorRuntimeRoot+"/../runtime/"+b.Stage
  case "duplicate":args[2]="{\"run_id\":99,"+args[2][1:]
  case "unknown":args[2]="{\"unknown\":true,"+args[2][1:]
  case "whitespace":args[2]+=" "
  case "oversize":args[2]=strings.Repeat("x",1025)
  }
  got,err:=ParseNativeSupervisorLaunchArgs(args)
  if (err==nil)!=(name=="valid") || (err==nil && got!=b){t.Fatal("argument decision")}
 })}
 a:=NativeLaunchApproval{Protocol:NativeLaunchApprovalProtocol,Binding:b,SupervisorSHA:strings.Repeat("c",64),RunnerUID:502,RunnerGID:20,IssuedUnix:1800000000,ExpiresUnix:1800000300}
 for _,name:=range []string{"valid","missing LF","extra LF","duplicate","unknown","oversize"}{t.Run("approval/"+name,func(t *testing.T){
  raw,err:=EncodeNativeLaunchApproval(a);if err!=nil{t.Fatal(err)}
  switch name{
  case "missing LF":raw=raw[:len(raw)-1]
  case "extra LF":raw=append(raw,'\n')
  case "duplicate":raw=append([]byte("{\"runner_uid\":502,"),raw[1:]...)
  case "unknown":raw=append([]byte("{\"unknown\":true,"),raw[1:]...)
  case "oversize":raw=[]byte(strings.Repeat("x",1025))
  }
  got,err:=DecodeNativeLaunchApproval(raw)
  if (err==nil)!=(name=="valid") || (err==nil && got!=a){t.Fatal("approval decision")}
 })}
}
