//go:build darwin || linux

package sdk

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func TestNativeReadinessStage(t *testing.T){
 if os.Geteuid()==0{t.Skip("nonroot fixture required")}
 for _,name:=range []string{"valid","bad basename","wrong digest","wrong owner","missing prep","existing intent","changed listener"}{t.Run(name,func(t *testing.T){
  base:=journalRoot(t)
  dir:=filepath.Join(base,"p00-job-stage.Abc12345")
  if name=="bad basename"{dir=filepath.Join(base,"other")}
  runner:=filepath.Join(dir,"job-runner");bin:=filepath.Join(runner,"bin")
  if os.Mkdir(dir,0700)!=nil || os.Mkdir(runner,0700)!=nil || os.Mkdir(bin,0700)!=nil{t.Fatal("fixture")}
  data:=[]byte("nonexecuted listener")
  sum:=sha256.Sum256(data);digest:=hex.EncodeToString(sum[:]);uid:=os.Geteuid()
  path:=filepath.Join(bin,"Runner.Listener")
  if os.WriteFile(path,data,0700)!=nil{t.Fatal("fixture")}
  if name!="missing prep"{writeStageFixture(t,dir,"native-prepared.json",nativeStagePreparation{Version:poc.RunnerVersion,Arch:"amd64",ArchiveVerified:true,ListenerSHA:digest})}
  switch name{
  case "wrong digest":digest=strings.Repeat("a",64)
  case "wrong owner":uid++
  case "existing intent":if os.WriteFile(filepath.Join(dir,"native-launch-intent.json"),[]byte("{}"),0600)!=nil{t.Fatal("fixture")}
  case "changed listener":if os.WriteFile(path,[]byte("different"),0700)!=nil{t.Fatal("fixture")}
  }
  if (inspectReadinessStage(dir,uid,digest)==nil)!=(name=="valid"){t.Fatal("incorrect stage decision")}
 })}
}
func TestNativeReadinessSlot(t *testing.T){
 for _,name:=range []string{"available","active journal","stage reserved","approval exists","symlink conflict","invalid stage"}{t.Run(name,func(t *testing.T){
  dir:=journalRoot(t);stage:="p00-job-stage.Abc12345"
  switch name{
  case "active journal":if os.Mkdir(filepath.Join(dir,activeJobDirectory),0700)!=nil{t.Fatal("fixture")}
  case "stage reserved":if os.Mkdir(filepath.Join(dir,stage),0700)!=nil{t.Fatal("fixture")}
  case "approval exists":if os.WriteFile(filepath.Join(dir,stage+".approval.json"),[]byte("{}"),0600)!=nil{t.Fatal("fixture")}
  case "symlink conflict":if os.Symlink("missing",filepath.Join(dir,stage))!=nil{t.Fatal("fixture")}
  case "invalid stage":stage="../unsafe"
  }
  if readinessSlotAvailable(dir,stage)!=(name=="available"){t.Fatal("incorrect slot decision")}
 })}
}
func TestNativeReadinessReadOnlyGuard(t *testing.T){
 ctx,cancel:=context.WithCancel(context.Background());cancel()
 v,err:=InspectNativeReadiness(ctx,"p00-job-stage.Abc12345",strings.Repeat("a",64),"/nonexistent")
 if err==nil || v.LiveLaunchEnabled || v.HostVerified{t.Fatal("cancelled readiness accepted")}
 dir:=journalRoot(t);file:=filepath.Join(dir,"archive")
 if os.WriteFile(file,[]byte("not pinned"),0600)!=nil{t.Fatal("fixture")}
 if _,err:=readReadinessArchive(file);err==nil{t.Fatal("wrong archive accepted")}
}
