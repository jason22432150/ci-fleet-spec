package poc

import (
 "strings"
 "testing"
)

func TestNativeJobEvidenceBinding(t *testing.T){
 b:=NativeJobBinding{RepositoryID:appSandboxID,SetID:7,RunID:99,RequestID:42,RunnerID:5,
  Label:"ci-fleet-p00-job-0123456789abcdef01234567",Commit:jobTestSHA,
  Stage:"p00-job-stage.Abc12345",ListenerSHA:strings.Repeat("a",64)}
 for _,tc:=range []struct{name string;edit func(*NativeJobBinding,*int,*NativeJobIntent,*NativeJobStarted,*NativeJobExited);start,exit bool}{
  {name:"success",start:true,exit:true},
  {name:"nonzero natural exit",edit:func(_ *NativeJobBinding,_ *int,_ *NativeJobIntent,_ *NativeJobStarted,e *NativeJobExited){e.Process.ExitZero=false},start:true,exit:true},
  {name:"wrong repository",edit:func(b *NativeJobBinding,_ *int,_ *NativeJobIntent,_ *NativeJobStarted,_ *NativeJobExited){b.RepositoryID++}},
  {name:"wrong set",edit:func(b *NativeJobBinding,_ *int,_ *NativeJobIntent,_ *NativeJobStarted,_ *NativeJobExited){b.SetID++}},
  {name:"wrong run",edit:func(b *NativeJobBinding,_ *int,_ *NativeJobIntent,_ *NativeJobStarted,_ *NativeJobExited){b.RunID++}},
  {name:"wrong request",edit:func(b *NativeJobBinding,_ *int,_ *NativeJobIntent,_ *NativeJobStarted,_ *NativeJobExited){b.RequestID++}},
  {name:"wrong runner",edit:func(b *NativeJobBinding,_ *int,_ *NativeJobIntent,_ *NativeJobStarted,_ *NativeJobExited){b.RunnerID++}},
  {name:"wrong stage",edit:func(b *NativeJobBinding,_ *int,_ *NativeJobIntent,_ *NativeJobStarted,_ *NativeJobExited){b.Stage="p00-job-stage.Zbc12345"}},
  {name:"path traversal",edit:func(b *NativeJobBinding,_ *int,_ *NativeJobIntent,_ *NativeJobStarted,_ *NativeJobExited){b.Stage="../p00-job-stage.Abc12345"}},
  {name:"wrong listener",edit:func(b *NativeJobBinding,_ *int,_ *NativeJobIntent,_ *NativeJobStarted,_ *NativeJobExited){b.ListenerSHA=strings.Repeat("b",64)}},
  {name:"wrong commit",edit:func(b *NativeJobBinding,_ *int,_ *NativeJobIntent,_ *NativeJobStarted,_ *NativeJobExited){b.Commit=strings.Repeat("b",40)}},
  {name:"wrong label",edit:func(b *NativeJobBinding,_ *int,_ *NativeJobIntent,_ *NativeJobStarted,_ *NativeJobExited){b.Label="ci-fleet-p00-job-aaaaaaaaaaaaaaaaaaaaaaaa"}},
  {name:"wrong supervisor",edit:func(_ *NativeJobBinding,p *int,_ *NativeJobIntent,_ *NativeJobStarted,_ *NativeJobExited){*p=200}},
  {name:"not group leader",edit:func(_ *NativeJobBinding,_ *int,i *NativeJobIntent,_ *NativeJobStarted,_ *NativeJobExited){i.SupervisorPGID=3}},
  {name:"wrong protocol",edit:func(_ *NativeJobBinding,_ *int,i *NativeJobIntent,_ *NativeJobStarted,_ *NativeJobExited){i.Protocol="synthetic-job-v1"}},
  {name:"child same as supervisor",edit:func(_ *NativeJobBinding,_ *int,_ *NativeJobIntent,s *NativeJobStarted,_ *NativeJobExited){s.ChildPID=100}},
  {name:"exit wrong child",edit:func(_ *NativeJobBinding,_ *int,_ *NativeJobIntent,_ *NativeJobStarted,e *NativeJobExited){e.Start.ChildPID++},start:true},
  {name:"exit unknown",edit:func(_ *NativeJobBinding,_ *int,_ *NativeJobIntent,_ *NativeJobStarted,e *NativeJobExited){e.Process.Exited=false;e.Process.ExitZero=false},start:true},
  {name:"never started",edit:func(_ *NativeJobBinding,_ *int,_ *NativeJobIntent,_ *NativeJobStarted,e *NativeJobExited){e.Process.Started=false},start:true},
 }{t.Run(tc.name,func(t *testing.T){
  expected,pid:=b,100
  i:=NativeJobIntent{Protocol:NativeBoundJobProtocol,Binding:b,SupervisorPID:pid,SupervisorPGID:pid}
  s:=NativeJobStarted{Intent:i,ChildPID:101}
  e:=NativeJobExited{Start:s,Process:JobProcessEvidence{Started:true,Exited:true,ExitZero:true}}
  if tc.edit!=nil{tc.edit(&expected,&pid,&i,&s,&e)}
  if MatchesNativeJobStart(expected,pid,i,s)!=tc.start || MatchesNativeJobExit(expected,pid,i,s,e)!=tc.exit{t.Fatal("unexpected evidence binding")}
 })}
}
