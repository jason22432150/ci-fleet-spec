//go:build darwin

package main

import (
 "bytes"
 "os"
 "os/exec"
 "path/filepath"
 "reflect"
 "strings"
 "testing"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func TestNativeJobCommandContract(t *testing.T){
 dir:=tempPrivate(t)
 bin:=filepath.Join(dir,"bin")
 if err:=os.Mkdir(bin,0700);err!=nil{t.Fatal(err)}
 binary:=filepath.Join(bin,"Runner.Listener")
 // Not an executable fixture: only construct the command, never start it.
 if err:=os.WriteFile(binary,[]byte("fixture"),0700);err!=nil{t.Fatal(err)}
 secret:=syntheticNativeJIT("valid")
 cmd,err:=nativeRunnerCommand(dir,secret)
 if err!=nil{t.Fatal(err)}
 if cmd.Path!=binary || !reflect.DeepEqual(cmd.Args,[]string{binary,"run"}) || cmd.Dir!=dir ||
  cmd.Cancel!=nil || cmd.Stdin!=nil || cmd.Stdout!=nil || cmd.Stderr!=nil ||
  !reflect.DeepEqual(cmd.Env,poc.NativeRunnerEnv(secret)) || strings.Contains(strings.Join(cmd.Args," "),secret){t.Fatal("unsafe native command")}
 for _,input:=range []string{"",poc.NativeProbeValue,"bad\nframe",strings.Repeat("A",maxDetachedFrame+1),"c3ludGhldGljLWZpeHR1cmU=",syntheticNativeJIT("extra path"),syntheticNativeJIT("work path"),syntheticNativeJIT("update enabled")}{
  if _,err:=nativeRunnerCommand(dir,input);err==nil{t.Fatal("invalid input accepted")}
 }
 if err:=os.Chmod(binary,0755);err!=nil{t.Fatal(err)}
 if _,err:=nativeRunnerCommand(dir,secret);err==nil{t.Fatal("unexpected file mode accepted")}
 // The hosted temp fixture cannot meet the actual cifleet stage gate.
 if nativeStage(binary,dir) || prepareNative(binary,dir)==nil || runPreparedNativeJob(binary,dir,secret,poc.NativeJobBinding{},nil)==nil{t.Fatal("unstaged native execution accepted")}
}

func TestBoundNativeFixtureChild(t *testing.T){
 switch os.Getenv("P00_BOUND_CHILD_TEST"){
 case "success":os.Exit(0)
 case "failure":os.Exit(7)
 }
}

func TestBoundNativeChildEvidence(t *testing.T){
 for _,mode:=range []string{"success","failure","start record collision","result collision","disposition collision"}{t.Run(mode,func(t *testing.T){
  dir:=tempPrivate(t)
  b:=poc.NativeJobBinding{RepositoryID:1478892166,SetID:7,RunID:99,RequestID:42,RunnerID:5,
   Label:"ci-fleet-p00-job-0123456789abcdef01234567",Commit:strings.Repeat("a",40),
   Stage:"p00-job-stage.Abc12345",ListenerSHA:strings.Repeat("b",64)}
  intent:=poc.NativeJobIntent{Protocol:poc.NativeBoundJobProtocol,Binding:b,SupervisorPID:os.Getpid(),SupervisorPGID:os.Getpid()}
  if persist(dir,"native-launch-intent.json",intent)!=nil{t.Fatal("fixture intent")}
  if mode=="start record collision" || mode=="result collision" || mode=="disposition collision"{
   name:="native-started.json";if mode=="result collision"{name="native-result.json"};if mode=="disposition collision"{name="native-exit-disposition.json"}
   if err:=os.WriteFile(filepath.Join(dir,name),[]byte("existing"),0600);err!=nil{t.Fatal("fixture collision")}
  }
  childMode:="success";if mode=="failure"{childMode="failure"}
  cmd:=exec.Command(os.Args[0],"-test.run=^TestBoundNativeFixtureChild$")
  cmd.Env=append(os.Environ(),"P00_BOUND_CHILD_TEST="+childMode)
  var report bytes.Buffer
  err:=runBoundNativeChildReported(dir,intent,cmd,&report)
  if (err==nil)!=(mode=="success") || cmd.ProcessState==nil || !cmd.ProcessState.Exited(){t.Fatal("natural child wait or outcome incorrect")}
  if mode=="start record collision" || mode=="result collision" || mode=="disposition collision"{
   name:="native-started.json";if mode=="result collision"{name="native-result.json"};if mode=="disposition collision"{name="native-exit-disposition.json"}
   raw,err:=os.ReadFile(filepath.Join(dir,name));if err!=nil || string(raw)!="existing"{t.Fatal("evidence overwritten")}
   return
  }
  var disposition struct{
   Start poc.NativeJobStarted `json:"start"`
   Observation poc.NativeRunnerExitObservation `json:"observation"`
  }
  if readProbeEvidence(dir,"native-exit-disposition.json",&disposition)!=nil || disposition.Start.ChildPID!=cmd.Process.Pid ||
   disposition.Observation!=poc.ObserveNativeRunnerExit(cmd.ProcessState){t.Fatal("exit disposition mismatch")}
  var start poc.NativeJobStarted;var exit poc.NativeJobExited
  reported,reportErr:=poc.ReadNativeJobReport(&report,b,intent.SupervisorPID)
  if reportErr!=nil || reported.Start.ChildPID!=cmd.Process.Pid || reported.Process.ExitZero!=(mode=="success"){t.Fatal("direct report mismatch")}
  if readProbeEvidence(dir,"native-started.json",&start)!=nil || readProbeEvidence(dir,"native-result.json",&exit)!=nil ||
   !poc.MatchesNativeJobExit(b,intent.SupervisorPID,intent,start,exit) || start.ChildPID!=cmd.Process.Pid ||
   exit.Process.ExitZero!=(mode=="success"){t.Fatal("bound process evidence incorrect")}
 })}
}
