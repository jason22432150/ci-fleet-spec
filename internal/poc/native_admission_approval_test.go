package poc

import (
 "strings"
 "testing"
 "time"
)

func TestNativeAdmissionApproval(t *testing.T){
 now:=time.Unix(1800000000,0)
 for _,name:=range []string{"valid","wrong protocol","wrong repo","wrong label","wrong commit","wrong stage","wrong listener","wrong supervisor","root UID","admin GID","expired","future","overlong"}{t.Run(name,func(t *testing.T){
  a:=NativeAdmissionApproval{Protocol:NativeAdmissionApprovalProtocol,RepositoryID:appSandboxID,
   Label:"ci-fleet-p00-job-0123456789abcdef01234567",Commit:strings.Repeat("a",40),Stage:"p00-job-stage.Abc12345",
   ListenerSHA:strings.Repeat("b",64),SupervisorSHA:strings.Repeat("c",64),RunnerUID:502,RunnerGID:20,
   IssuedUnix:now.Unix(),ExpiresUnix:now.Unix()+600}
  switch name{
  case "wrong protocol":a.Protocol="other"
  case "wrong repo":a.RepositoryID++
  case "wrong label":a.Label="other"
  case "wrong commit":a.Commit="main"
  case "wrong stage":a.Stage="../unsafe"
  case "wrong listener":a.ListenerSHA="invalid"
  case "wrong supervisor":a.SupervisorSHA="invalid"
  case "root UID":a.RunnerUID=0
  case "admin GID":a.RunnerGID=80
  case "expired":a.IssuedUnix=now.Unix()-1;a.ExpiresUnix=now.Unix()
  case "future":a.IssuedUnix++
  case "overlong":a.ExpiresUnix++
  }
  if a.ValidAt(now)!=(name=="valid"){t.Fatal("approval decision")}
 })}
}
