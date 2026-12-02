//go:build darwin || linux

package sdk

import (
 "context"
 "encoding/json"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "syscall"
 "testing"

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
 child:=exec.Command(os.Args[0],"-test.run=^TestNativeReportFixtureChild$")
 if child.Start()!=nil{os.Exit(9)}
 s:=poc.NativeJobStarted{Intent:poc.NativeJobIntent{Protocol:poc.NativeBoundJobProtocol,Binding:b,SupervisorPID:os.Getpid(),SupervisorPGID:syscall.Getpgrp()},ChildPID:child.Process.Pid}
 if mode=="wrong binding"{s.Intent.Binding.RunID++}
 startErr:=poc.WriteNativeJobStart(report,s)
 e,err:=poc.WaitJobProcess(child)
 if err!=nil || startErr!=nil{os.Exit(9)}
 if mode=="nonzero" || mode=="mismatch"{e.ExitZero=false}
 if mode!="missing exit"{_ = poc.WriteNativeJobExit(report,poc.NativeJobExited{Start:s,Process:e})}
 _=report.Close()
 if mode=="nonzero"{os.Exit(7)}
 os.Exit(0)
}
func TestNativeReportFixtureChild(t *testing.T){}
func TestJournaledNativeSupervisorReport(t *testing.T){
 for _,mode:=range []string{"success","nonzero","mismatch","wrong binding","missing exit"}{t.Run(mode,func(t *testing.T){
  ctx:=context.Background();j,p,g,c:=launchFixture(t)
  b:=poc.NativeJobBinding{RepositoryID:jobProbeRepoID,SetID:7,RunID:99,RequestID:42,RunnerID:5,Label:probeLabel,Commit:reviewedSHA,Stage:"p00-job-stage.Abc12345",ListenerSHA:strings.Repeat("b",64)}
  // Isolated end-of-handoff fixture. Stage/credential verification is
  // exercised by TestJournaledNativeStage, not bypassed in the live path.
  if handoffSingleJobJournaled(ctx,j,p,g,reviewedSHA,c,func(_ context.Context,r io.Reader)error{_,err:=io.Copy(io.Discard,r);return err},true)!=nil{t.Fatal("handoff fixture")}
  n:=j.record;n.NativeBinding=&b;n.NativeArchiveVerified=true
  if j.write(n)!=nil{t.Fatal("binding fixture")}
  j.nativeStage=&boundNativeStage{binding:b}
  // A forged runner-side result must never affect the pipe collector.
  if os.WriteFile(filepath.Join(j.dir,"native-result.json"),[]byte("forged"),0600)!=nil{t.Fatal("fixture")}
  rd,wr,err:=os.Pipe();if err!=nil{t.Fatal(err)}
  defer rd.Close();defer wr.Close()
  raw,_:=json.Marshal(b)
  cmd:=exec.Command(os.Args[0],"-test.run=^TestNativeReportFixtureSupervisor$")
  cmd.Env=[]string{"P00_REPORT_FIXTURE="+mode,"P00_REPORT_BINDING="+string(raw)}
  cmd.ExtraFiles=[]*os.File{wr};cmd.SysProcAttr=&syscall.SysProcAttr{Setsid:true}
  if cmd.Start()!=nil{t.Fatal("fixture supervisor start")}
  _=wr.Close()
  err=collectNativeJobReport(ctx,j,cmd,rd)
  want:=mode=="success" || mode=="nonzero"
  if (err==nil)!=want || cmd.ProcessState==nil || !cmd.ProcessState.Exited() || j.record.NativeReportObserved!=want{t.Fatal("unexpected report result")}
  if want{
   if j.record.Phase!="native_report_observed" || j.record.NativeSupervisorPID!=cmd.Process.Pid ||
    j.record.NativeChildPID<=1 || j.record.NativeExitZero==nil || *j.record.NativeExitZero!=(mode=="success"){t.Fatal("wrong persisted report")}
  }else{
   phase:="native_report_started";if mode=="wrong binding"{phase="native_report_intent"}
   if j.record.Phase!=phase || j.record.NativeExitZero!=nil{t.Fatal("ambiguous report not fenced")}
  }
  if collectNativeJobReport(ctx,j,cmd,rd)==nil{t.Fatal("report replay")}
  if j.checkpoint(ctx,p,g,reviewedSHA,jobEventCheckpoint{RunID:99,RequestID:42,MessageID:1})==nil{t.Fatal("report enabled ACK")}
 })}
}
