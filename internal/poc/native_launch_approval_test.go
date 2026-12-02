package poc

import (
 "strings"
 "testing"
 "time"
)

func TestNativeLaunchApproval(t *testing.T){
 b:=NativeJobBinding{RepositoryID:appSandboxID,SetID:7,RunID:99,RequestID:42,RunnerID:5,Label:"ci-fleet-p00-job-0123456789abcdef01234567",Commit:strings.Repeat("a",40),Stage:"p00-job-stage.Abc12345",ListenerSHA:strings.Repeat("b",64)}
 now:=time.Unix(1800000000,0)
 for _,name:=range []string{"valid","wrong protocol","wrong repository","wrong run","wrong commit","wrong stage","wrong listener","wrong supervisor","wrong UID","wrong GID","root UID","admin GID","expired","future","overlong","invalid interval"}{t.Run(name,func(t *testing.T){
  digest:=strings.Repeat("c",64);uid,gid:=uint32(502),uint32(20)
  a:=NativeLaunchApproval{Protocol:NativeLaunchApprovalProtocol,Binding:b,SupervisorSHA:digest,RunnerUID:uid,RunnerGID:gid,IssuedUnix:now.Unix()-1,ExpiresUnix:now.Unix()+299}
  switch name{
  case "wrong protocol":a.Protocol="other"
  case "wrong repository":a.Binding.RepositoryID++
  case "wrong run":a.Binding.RunID++
  case "wrong commit":a.Binding.Commit=strings.Repeat("d",40)
  case "wrong stage":a.Binding.Stage="p00-job-stage.Abc12346"
  case "wrong listener":a.Binding.ListenerSHA=strings.Repeat("d",64)
  case "wrong supervisor":digest=strings.Repeat("d",64)
  case "wrong UID":uid++
  case "wrong GID":gid++
  case "root UID":uid=0;a.RunnerUID=0
  case "admin GID":gid=80;a.RunnerGID=80
  case "expired":a.ExpiresUnix=now.Unix()
  case "future":a.IssuedUnix=now.Unix()+1
  case "overlong":a.ExpiresUnix++
  case "invalid interval":a.ExpiresUnix=a.IssuedUnix
  }
  if a.Matches(b,digest,uid,gid,now)!=(name=="valid"){t.Fatal("incorrect approval decision")}
 })}
}
