//go:build darwin || linux

package sdk

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "syscall"
 "testing"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// Fixed local test binary only: no Runner, network or live credentials.
func TestNativeReportFixtureSupervisor(t *testing.T){
 mode:=os.Getenv("P00_REPORT_FIXTURE")
 if mode==""{return}
 var b poc.NativeJobBinding
 if json.Unmarshal([]byte(os.Getenv("P00_REPORT_BINDING")),&b)!=nil{os.Exit(9)}
 report:=os.NewFile(3,"report")
 if report==nil{os.Exit(9)}
 syscall.CloseOnExec(3)
 frame,err:=io.ReadAll(io.LimitReader(os.Stdin,jobJITMax+2))
 expected:=strings.Repeat("x",jobJITMax)+"\n"
 if mode=="vertical" || strings.HasPrefix(mode,"concurrent"){expected="synthetic-jit-secret\n"}
 if err!=nil || string(frame)!=expected{os.Exit(9)}
 _=os.Stdin.Close()
 child:=exec.Command(os.Args[0],"-test.run=^TestNativeReportFixtureChild$")
 if strings.HasPrefix(mode,"concurrent") && mode!="concurrent invalid start"{child.Env=[]string{"P00_REPORT_RELEASE="+os.Getenv("P00_REPORT_RELEASE")}}
 if child.Start()!=nil{os.Exit(9)}
 s:=poc.NativeJobStarted{Intent:poc.NativeJobIntent{Protocol:poc.NativeBoundJobProtocol,Binding:b,SupervisorPID:os.Getpid(),SupervisorPGID:syscall.Getpgrp()},ChildPID:child.Process.Pid}
 if mode=="wrong binding" || mode=="concurrent invalid start"{s.Intent.Binding.RunID++}
 startErr:=poc.WriteNativeJobStart(report,s)
 e,err:=poc.WaitJobProcess(child)
 if err!=nil || startErr!=nil{os.Exit(9)}
 if mode=="nonzero" || mode=="mismatch"{e.ExitZero=false}
 if mode!="missing exit" && mode!="concurrent missing exit"{_ = poc.WriteNativeJobExit(report,poc.NativeJobExited{Start:s,Process:e})}
 _=report.Close()
 if mode=="nonzero"{os.Exit(7)}
 os.Exit(0)
}
func TestNativeReportFixtureChild(t *testing.T){
 path:=os.Getenv("P00_REPORT_RELEASE")
 if path==""{return}
 until:=time.Now().Add(12*time.Second)
 for time.Now().Before(until){
  if _,err:=os.Stat(path);err==nil{return}
  time.Sleep(10*time.Millisecond)
 }
 os.Exit(9)
}
func TestJournaledNativeSupervisorReport(t *testing.T){
 for _,mode:=range []string{"success","nonzero","mismatch","wrong binding","missing exit","no approval","preconfigured pipe","start failure","copied handle","cancelled collection","report intent write fails"}{t.Run(mode,func(t *testing.T){
  ctx:=context.Background();j,p,g,c:=launchFixture(t)
  if os.Geteuid()==0{t.Skip("nonroot stage fixture required")}
  j.record.SessionRequired=true
  dir:=filepath.Join(journalRoot(t),"p00-job-stage.Abc12345")
  runner:=filepath.Join(dir,"job-runner");bin:=filepath.Join(runner,"bin")
  if os.Mkdir(dir,0700)!=nil || os.Mkdir(runner,0700)!=nil || os.Mkdir(bin,0700)!=nil{t.Fatal("stage fixture")}
  data:=[]byte("synthetic, not an executable")
  digest:=sha256.Sum256(data)
  sha:=hex.EncodeToString(digest[:])
  if os.WriteFile(filepath.Join(bin,"Runner.Listener"),data,0700)!=nil{t.Fatal("listener fixture")}
  writeStageFixture(t,dir,"native-prepared.json",nativeStagePreparation{Version:poc.RunnerVersion,Arch:"amd64",ArchiveVerified:true,ListenerSHA:sha})
  if bindSingleJobNativeStageWithDigest(ctx,j,p,g,reviewedSHA,dir,os.Geteuid(),sha,true,true)!=nil{t.Fatal("stage binding fixture")}
  b:=*j.record.NativeBinding
  raw,_:=json.Marshal(b)
  cmd:=exec.Command(os.Args[0],"-test.run=^TestNativeReportFixtureSupervisor$")
  cmd.Env=[]string{"P00_REPORT_FIXTURE="+mode,"P00_REPORT_BINDING="+string(raw)}
  if mode=="preconfigured pipe"{cmd.Stdin=strings.NewReader("unsafe")}
  if mode=="start failure"{cmd.Path=filepath.Join(dir,"missing")}
  h,err:=launchOwnedNativeSupervisor(ctx,j,p,g,reviewedSHA,c,cmd,mode!="no approval")
  if mode=="no approval" || mode=="preconfigured pipe" || mode=="start failure"{
   if err==nil || h!=nil || cmd.Process!=nil{t.Fatal("unexpected launch")}
   if mode=="start failure" && (j.record.Phase!="launch_intent" || !p.quarantined || c.value!=""){t.Fatal("ambiguous launch not fenced")}
   return
  }
  if err!=nil || h==nil || j.nativeSupervisor!=h || j.record.Phase!="handoff_delivered" || c.value!=""{t.Fatal("owned launch failed")}
  if launch,err:=launchOwnedNativeSupervisor(ctx,j,p,g,reviewedSHA,c,cmd,true);err==nil || launch!=nil{t.Fatal("launch replay")}
  // A forged stage-side file cannot override the dedicated pipe.
  if os.WriteFile(filepath.Join(dir,"native-result.json"),[]byte("forged"),0600)!=nil{t.Fatal("fixture")}
  if mode=="copied handle"{copy:=*h;if collectNativeJobReport(ctx,j,&copy)==nil || h.claimed{t.Fatal("copied handle accepted")}}
  if mode=="cancelled collection" || mode=="report intent write fails"{
   if mode=="cancelled collection"{cancelled,cancel:=context.WithCancel(ctx);cancel();ctx=cancelled}
   if mode=="report intent write fails"{if os.WriteFile(filepath.Join(j.dir,"000008.json"),[]byte("existing"),0600)!=nil{t.Fatal("fixture")}}
   if collectNativeJobReport(ctx,j,h)==nil || cmd.ProcessState==nil || !h.claimed{t.Fatal("early failure did not reap")}
   return
  }
  err=collectNativeJobReport(ctx,j,h)
  want:=mode=="success" || mode=="nonzero" || mode=="copied handle"
  if (err==nil)!=want || cmd.ProcessState==nil || !cmd.ProcessState.Exited() || j.record.NativeReportObserved!=want{t.Fatal("unexpected report result")}
  if want{
   if j.record.Phase!="native_report_observed" || j.record.NativeSupervisorPID!=cmd.Process.Pid ||
    j.record.NativeChildPID<=1 || j.record.NativeExitZero==nil || *j.record.NativeExitZero!=(mode!="nonzero"){t.Fatal("wrong persisted report")}
  }else{
   phase:="native_report_started";if mode=="wrong binding"{phase="native_report_intent"}
   if j.record.Phase!=phase || j.record.NativeExitZero!=nil{t.Fatal("ambiguous report not fenced")}
  }
  if collectNativeJobReport(ctx,j,h)==nil{t.Fatal("report replay")}
  if j.checkpoint(ctx,p,g,reviewedSHA,jobEventCheckpoint{RunID:99,RequestID:42,MessageID:1})==nil{t.Fatal("report enabled ACK")}
 })}
}
