//go:build darwin || linux

package sdk

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "io"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)
func writeStageFixture(t *testing.T,dir,name string,v any){
 t.Helper()
 raw,err:=json.Marshal(v)
 if err!=nil || os.WriteFile(filepath.Join(dir,name),raw,0600)!=nil{t.Fatal("stage fixture")}
}
func TestJournaledNativeStage(t *testing.T){
 for _,name:=range []string{"success","nonzero exit","no approval","wrong digest","wrong owner","wrong mode","symlink prep","hardlink prep","reused stage","stage replaced","wrong PID","wrong binding","changed child","missing exit","unknown field","binding write fails","missing listener","listener wrong mode","listener symlink","listener hardlink","bin symlink","wrong listener bytes","listener changed after binding","listener replaced same bytes","bin replaced after binding","unverified archive proof","invalid pinned archive"}{t.Run(name,func(t *testing.T){
  if os.Geteuid()==0{t.Skip("nonroot stage owner required")}
  ctx:=context.Background();j,p,g,c:=launchFixture(t)
  j.record.SessionRequired=true // exercise new creation-path handoff gate
  root:=journalRoot(t);dir:=filepath.Join(root,"p00-job-stage.Abc12345")
  if err:=os.Mkdir(dir,0700);err!=nil{t.Fatal(err)}
  listenerBytes:=[]byte("synthetic listener fixture, never executed")
  hash:=sha256.Sum256(listenerBytes)
  digest:=hex.EncodeToString(hash[:])
  runnerDir:=filepath.Join(dir,"job-runner");binDir:=filepath.Join(runnerDir,"bin")
  if os.Mkdir(runnerDir,0700)!=nil || os.Mkdir(binDir,0755)!=nil{t.Fatal("listener fixture directory")}
  listener:=filepath.Join(binDir,"Runner.Listener")
  if os.WriteFile(listener,listenerBytes,0700)!=nil{t.Fatal("listener fixture")}
  prep:=nativeStagePreparation{Version:poc.RunnerVersion,Arch:"amd64",ArchiveVerified:true,ListenerSHA:digest}
  writeStageFixture(t,dir,"native-prepared.json",prep)
  uid:=os.Geteuid()
  switch name{
  case "wrong digest":digest=strings.Repeat("b",64)
  case "missing listener":if os.Remove(listener)!=nil{t.Fatal("fixture")}
  case "listener wrong mode":if os.Chmod(listener,0755)!=nil{t.Fatal("fixture")}
  case "listener symlink":
   target:=filepath.Join(root,"listener")
   if os.Rename(listener,target)!=nil || os.Symlink(target,listener)!=nil{t.Fatal("fixture")}
  case "listener hardlink":if os.Link(listener,filepath.Join(root,"listener"))!=nil{t.Fatal("fixture")}
  case "bin symlink":
   target:=filepath.Join(root,"bin")
   if os.Rename(binDir,target)!=nil || os.Symlink(target,binDir)!=nil{t.Fatal("fixture")}
  case "wrong listener bytes":
   if os.WriteFile(listener,[]byte("different executable"),0700)!=nil{t.Fatal("fixture")}
  case "wrong owner":uid++
  case "wrong mode":if os.Chmod(dir,0755)!=nil{t.Fatal("fixture")}
  case "symlink prep":
   path:=filepath.Join(dir,"native-prepared.json");target:=filepath.Join(root,"prep")
   if os.Rename(path,target)!=nil || os.Symlink(target,path)!=nil{t.Fatal("fixture")}
  case "hardlink prep":if os.Link(filepath.Join(dir,"native-prepared.json"),filepath.Join(root,"link"))!=nil{t.Fatal("fixture")}
  case "reused stage":writeStageFixture(t,dir,"native-started.json",map[string]bool{"old":true})
  case "binding write fails":if os.WriteFile(filepath.Join(j.dir,"000005.json"),[]byte("existing"),0600)!=nil{t.Fatal("fixture")}
  }
  calls:=0
  handoff:=func()error{return handoffSingleJobJournaled(ctx,j,p,g,reviewedSHA,c,func(_ context.Context,r io.Reader)error{
   calls++;_,err:=io.Copy(io.Discard,r);return err
  },true)}
  if handoff()==nil || calls!=0{t.Fatal("handoff before stage binding")}
  if name=="invalid pinned archive"{
   if bindSingleJobNativeStage(ctx,j,p,g,reviewedSHA,dir,uid,strings.NewReader("fixture not pinned archive"),true)==nil ||
    j.record.NativeBinding!=nil || handoff()==nil || calls!=0{t.Fatal("unpinned archive accepted")}
   return
  }
  // The archive parser is tested separately in internal/poc. Here use
  // an isolated synthetic successful proof to exercise the stage gate.
  err:=bindSingleJobNativeStageWithDigest(ctx,j,p,g,reviewedSHA,dir,uid,digest,name!="unverified archive proof",name!="no approval")
  switch name{
  case "no approval","wrong digest","wrong owner","wrong mode","symlink prep","hardlink prep","reused stage","binding write fails","missing listener","listener wrong mode","listener symlink","listener hardlink","bin symlink","wrong listener bytes","unverified archive proof":
   if err==nil || handoff()==nil || calls!=0{t.Fatal("invalid stage accepted")};return
  }
  if err!=nil || !j.record.NativeArchiveVerified || j.record.NativeBinding==nil || j.record.NativeBinding.Stage!=filepath.Base(dir){t.Fatal("binding failed")}
  if bindSingleJobNativeStageWithDigest(ctx,j,p,g,reviewedSHA,dir,uid,digest,true,true)==nil{t.Fatal("stage rebound")}
  if name=="stage replaced"{
   if os.Rename(dir,dir+".old")!=nil || os.Mkdir(dir,0700)!=nil{t.Fatal("fixture")}
   writeStageFixture(t,dir,"native-prepared.json",prep)
   if handoff()==nil || calls!=0{t.Fatal("replaced stage accepted")}
   return
  }
  switch name{
  case "listener changed after binding":
   if os.WriteFile(listener,[]byte("changed executable"),0700)!=nil{t.Fatal("fixture")}
  case "listener replaced same bytes":
   if os.Rename(listener,listener+".old")!=nil || os.WriteFile(listener,listenerBytes,0700)!=nil{t.Fatal("fixture")}
  case "bin replaced after binding":
   if os.Rename(binDir,binDir+".old")!=nil || os.Mkdir(binDir,0755)!=nil ||
    os.Link(filepath.Join(binDir+".old","Runner.Listener"),listener)!=nil ||
    os.Remove(filepath.Join(binDir+".old","Runner.Listener"))!=nil{t.Fatal("fixture")}
  }
  if name=="listener changed after binding" || name=="listener replaced same bytes" || name=="bin replaced after binding"{
   if handoff()==nil || calls!=0 || c.value==""{t.Fatal("changed stage allowed handoff")}
   return
  }
  if handoff()!=nil || calls!=1{t.Fatal("bound handoff failed")}
  b:=*j.record.NativeBinding
  i:=poc.NativeJobIntent{Protocol:poc.NativeBoundJobProtocol,Binding:b,SupervisorPID:100,SupervisorPGID:100}
  if name=="wrong binding"{i.Binding.RunID++}
  start:=poc.NativeJobStarted{Intent:i,ChildPID:101}
  exit:=poc.NativeJobExited{Start:start,Process:poc.JobProcessEvidence{Started:true,Exited:true,ExitZero:name!="nonzero exit"}}
  if observeSingleJobNativeStart(ctx,j,100)==nil{t.Fatal("missing start accepted")}
  writeStageFixture(t,dir,"native-launch-intent.json",i)
  if name=="unknown field"{
   raw,_:=json.Marshal(start);var v map[string]any;_ = json.Unmarshal(raw,&v);v["unexpected"]=true
   writeStageFixture(t,dir,"native-started.json",v)
  }else{writeStageFixture(t,dir,"native-started.json",start)}
  pid:=100;if name=="wrong PID"{pid=200}
  err=observeSingleJobNativeStart(ctx,j,pid)
  if name=="wrong PID" || name=="wrong binding" || name=="unknown field"{
   if err==nil || j.record.Phase!="handoff_delivered"{t.Fatal("wrong start accepted")};return
  }
  if err!=nil || j.record.Phase!="native_start_observed" || j.record.NativeChildPID!=101{t.Fatal("start observation failed")}
  if observeSingleJobNativeStart(ctx,j,pid)==nil{t.Fatal("start replay")}
  if name=="changed child"{exit.Start.ChildPID++}
  if name!="missing exit"{writeStageFixture(t,dir,"native-result.json",exit)}
  err=observeSingleJobNativeExit(ctx,j)
  if name=="changed child" || name=="missing exit"{
   if err==nil || j.record.Phase!="native_start_observed"{t.Fatal("wrong exit accepted")};return
  }
  if err!=nil || j.record.Phase!="native_exit_observed" || j.record.NativeExitZero==nil ||
   *j.record.NativeExitZero!=(name!="nonzero exit"){t.Fatal("exit observation failed")}
  if observeSingleJobNativeExit(ctx,j)==nil{t.Fatal("exit replay")}
  if j.checkpoint(ctx,p,g,reviewedSHA,jobEventCheckpoint{RunID:99,RequestID:42,MessageID:1})==nil{t.Fatal("observations enabled ACK")}
 })}
}
