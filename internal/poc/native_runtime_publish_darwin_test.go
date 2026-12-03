//go:build darwin

package poc

import (
 "context"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "testing"
 "time"
)

func TestNativeRuntimePublicationApprovalCheck(t *testing.T){
 const stage="p00-job-stage.Abc12345"
 b:=NativeJobBinding{RepositoryID:1478892166,SetID:7,RunID:99,RequestID:42,RunnerID:5,Label:"ci-fleet-p00-job-0123456789abcdef01234567",Commit:strings.Repeat("a",40),Stage:stage,ListenerSHA:strings.Repeat("b",64)}
 digest:=strings.Repeat("c",64)
 owner:=nativeRuntimeOwner{502,20}
 now:=time.Unix(2000000000,0)
 approved:=NativeLaunchApproval{Protocol:NativeLaunchApprovalProtocol,Binding:b,SupervisorSHA:digest,RunnerUID:502,RunnerGID:20,IssuedUnix:now.Unix()-1,ExpiresUnix:now.Unix()+60}
 for _,name:=range []string{"valid","missing","expired","wrong digest","wrong uid","changed bytes","wrong mode","hardlink","symlink","extra ACL","cancelled"}{t.Run(name,func(t *testing.T){
  parent,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal(err)}
  if os.Chmod(parent,0700)!=nil{t.Fatal("fixture")}
  path:=filepath.Join(parent,stage+".approval.json")
  data,err:=EncodeNativeLaunchApproval(approved);if err!=nil{t.Fatal(err)}
  if name!="missing"{
   if os.WriteFile(path,data,0600)!=nil{t.Fatal("fixture")}
  }
  ctx,cancel:=context.WithCancel(context.Background());defer cancel()
  n,h,o:=now,digest,owner
  switch name{
  case "expired":n=now.Add(time.Minute)
  case "wrong digest":h=strings.Repeat("d",64)
  case "wrong uid":o.uid++
  case "changed bytes":data[len(data)-2]=' ';if os.WriteFile(path,data,0600)!=nil{t.Fatal("fixture")}
  case "wrong mode":if os.Chmod(path,0644)!=nil{t.Fatal("fixture")}
  case "hardlink":if os.Link(path,filepath.Join(parent,"link"))!=nil{t.Fatal("fixture")}
  case "symlink":if os.Rename(path,path+".old")!=nil || os.Symlink(filepath.Base(path)+".old",path)!=nil{t.Fatal("fixture")}
  case "extra ACL":
   // Reuse the fixed system ACL command on this owned disposable file.
   cmd:=exec.CommandContext(ctx,"/bin/chmod","+a","user:daemon allow read",path)
   cmd.Dir="/";cmd.Env=[]string{"PATH=/usr/bin:/bin","LC_ALL=C"}
   if cmd.Run()!=nil{t.Fatal("fixture ACL")}
  case "cancelled":cancel()
  }
  if verifyRuntimePublicationApproval(ctx,parent,approved,h,o,n,os.Geteuid())!=(name=="valid"){t.Fatal("approval check mismatch")}
 })}
}
func TestNativeRuntimeSingleStage(t *testing.T){
 const stage="p00-job-stage.Abc12345"
 root:=t.TempDir()
 if nativeRuntimeSingleStage(root,stage){t.Fatal("empty namespace accepted")}
 if os.Mkdir(filepath.Join(root,stage),0700)!=nil{t.Fatal("fixture")}
 if !nativeRuntimeSingleStage(root,stage){t.Fatal("single stage denied")}
 if os.Mkdir(filepath.Join(root,"p00-job-stage.Def67890"),0700)!=nil{t.Fatal("fixture")}
 if nativeRuntimeSingleStage(root,stage){t.Fatal("second slot accepted")}
}
func TestNativeRuntimePublicationProductionGuard(t *testing.T){
 if PublishNativeRuntimeCandidate(context.Background(),NativeJobBinding{},nil,NativeLaunchApproval{},"")==nil{t.Fatal("untrusted publication")}
}
