//go:build darwin || linux

package sdk

import (
 "context"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)
func TestNativeApprovalJournalPublication(t *testing.T){
 b:=poc.NativeJobBinding{RepositoryID:jobProbeRepoID,SetID:7,RunID:99,RequestID:42,RunnerID:5,Label:probeLabel,Commit:reviewedSHA,Stage:"p00-job-stage.Abc12345",ListenerSHA:strings.Repeat("a",64)}
 now:=time.Now()
 a:=poc.NativeLaunchApproval{Protocol:poc.NativeLaunchApprovalProtocol,Binding:b,SupervisorSHA:strings.Repeat("b",64),RunnerUID:502,RunnerGID:20,IssuedUnix:now.Unix()-1,ExpiresUnix:now.Unix()+60}
 for _,name:=range []string{"valid","intent failure","file conflict","wrong binding","expired","wrong phase"}{t.Run(name,func(t *testing.T){
  root:=journalRoot(t)
  j,err:=createJobSlot(root,jobJournalRecord{Version:1,Phase:"jit_verified",NativeBinding:&b})
  if err!=nil{t.Fatal(err)}
  approval:=a
  path:=filepath.Join(root,b.Stage+".approval.json")
  switch name{
  case "intent failure":if os.WriteFile(filepath.Join(j.dir,"000002.json"),[]byte("{}"),0600)!=nil{t.Fatal("fixture")}
  case "file conflict":if os.WriteFile(path,[]byte("retain"),0600)!=nil{t.Fatal("fixture")}
  case "wrong binding":approval.Binding.RunID++
  case "expired":approval.ExpiresUnix=now.Unix()
  case "wrong phase":j.record.Phase="pre_create"
  }
  err=j.publishApprovalLocked(root,approval,now)
  if (err==nil)!=(name=="valid"){t.Fatal("publication decision")}
  switch name{
  case "valid":
   if j.record.Sequence!=3 || !j.record.NativeLaunchApprovalPublished ||
    j.record.NativeLaunchApprovalIntent==nil || *j.record.NativeLaunchApprovalIntent!=a{t.Fatal("receipt")}
   raw,err:=os.ReadFile(path);if err!=nil{t.Fatal(err)}
   got,err:=poc.DecodeNativeLaunchApproval(raw);if err!=nil || got!=a{t.Fatal("wire")}
   if j.publishApprovalLocked(root,approval,now)==nil || j.record.Sequence!=3{t.Fatal("replay")}
  case "file conflict":
   if j.record.NativeLaunchApprovalIntent==nil || j.record.NativeLaunchApprovalPublished{t.Fatal("missing intent fence")}
   raw,_:=os.ReadFile(path);if string(raw)!="retain"{t.Fatal("overwritten")}
   if j.publishApprovalLocked(root,approval,now)==nil{t.Fatal("retry")}
  default:
   if _,err:=os.Lstat(path);!os.IsNotExist(err){t.Fatal("unexpected approval file")}
  }
 })}
}
func TestNativeRootCommandGuard(t *testing.T){
 ctx,cancel:=context.WithCancel(context.Background());cancel()
 if cmd,err:=prepareRootNativeSupervisorCommand(ctx,nil,nil,poc.NativeLaunchApproval{});err==nil || cmd!=nil{t.Fatal("invalid root call")}
 j:=&jobJournal{}
 fixture:=exec.Command(os.Args[0]);fixture.Env=[]string{}
 if !j.rootNativeCommandReadyLocked(fixture){t.Fatal("fixture gate")}
 if j.rootNativeCommandReadyLocked(exec.Command(trustedNativeSupervisorPath)){t.Fatal("unapproved root command")}
 j.record.NativeLaunchApprovalIntent=&poc.NativeLaunchApproval{}
 if j.rootNativeCommandReadyLocked(fixture){t.Fatal("unpublished approval")}
 j.record.NativeLaunchApprovalPublished=true
 if j.rootNativeCommandReadyLocked(fixture){t.Fatal("foreign command")}
}
