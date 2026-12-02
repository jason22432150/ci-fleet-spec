//go:build darwin

package main

import (
 "encoding/json"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func TestNativeLaunchApprovalReservation(t *testing.T){
 b:=poc.NativeJobBinding{RepositoryID:1478892166,SetID:7,RunID:99,RequestID:42,RunnerID:5,Label:"ci-fleet-p00-job-0123456789abcdef01234567",Commit:strings.Repeat("a",40),Stage:"p00-job-stage.Abc12345",ListenerSHA:strings.Repeat("b",64)}
 now:=time.Unix(1800000000,0)
 for _,name:=range []string{"valid","missing","wrong digest","wrong binding","expired","wrong mode","symlink","hardlink","unknown field","duplicate field","existing reservation"}{t.Run(name,func(t *testing.T){
  parent:=tempPrivate(t)
  digest:=strings.Repeat("c",64);i:=isolatedRunnerIdentity{502,20}
  a:=poc.NativeLaunchApproval{Protocol:poc.NativeLaunchApprovalProtocol,Binding:b,SupervisorSHA:digest,RunnerUID:i.uid,RunnerGID:i.gid,IssuedUnix:now.Unix()-1,ExpiresUnix:now.Unix()+299}
  if name=="wrong binding"{a.Binding.RequestID++}
  if name=="expired"{a.ExpiresUnix=now.Unix()}
  file:=b.Stage+".approval.json";path:=filepath.Join(parent,file)
  if name!="missing" && persist(parent,file,a)!=nil{t.Fatal("fixture approval")}
  switch name{
  case "wrong digest":digest=strings.Repeat("d",64)
  case "wrong mode":if os.Chmod(path,0644)!=nil{t.Fatal("fixture mode")}
  case "symlink":if os.Rename(path,path+".old")!=nil || os.Symlink(path+".old",path)!=nil{t.Fatal("fixture symlink")}
  case "hardlink":if os.Link(path,path+".link")!=nil{t.Fatal("fixture hardlink")}
  case "unknown field","duplicate field":
   raw,_:=json.Marshal(a)
   prefix:="{\"unknown\":true,"
   if name=="duplicate field"{prefix="{\"protocol\":\""+poc.NativeLaunchApprovalProtocol+"\","}
   if os.WriteFile(path,[]byte(prefix+string(raw[1:])+"\n"),0600)!=nil{t.Fatal("fixture JSON")}
  case "existing reservation":if os.Mkdir(filepath.Join(parent,b.Stage),0700)!=nil{t.Fatal("fixture existing")}
  }
  dir,err:=reserveApprovedNativeLaunch(parent,b,digest,i,now)
  if (err==nil)!=(name=="valid"){t.Fatal("approval reservation decision")}
  if name!="valid"{
   if dir!=""{t.Fatal("invalid reservation returned")}
   if name!="existing reservation"{if _,err:=os.Lstat(filepath.Join(parent,b.Stage));!os.IsNotExist(err){t.Fatal("invalid approval created reservation")}}
   return
  }
  var got poc.NativeLaunchApproval
  if dir!=filepath.Join(parent,b.Stage) || readProbeEvidence(dir,"native-approval-consumed.json",&got)!=nil || got!=a{t.Fatal("durable approval receipt")}
  if _,err:=reserveApprovedNativeLaunch(parent,b,digest,i,now);err==nil{t.Fatal("approval replay")}
 })}
}
