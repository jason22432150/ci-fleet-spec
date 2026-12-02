//go:build darwin || linux

package sdk

import (
 "context"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/actions/scaleset"
 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func launchFixture(t *testing.T)(*jobJournal,*singleJobProbe,*singleJobTransport,*jobJITCredential){
 t.Helper()
 ctx:=context.Background()
 p,_:=newSingleJobProbe(99,probeLabel);g,_:=testJobGate(t,200)
 h:=&admissionSession{s:scaleset.RunnerScaleSetSession{SessionID:[16]byte{1},RunnerScaleSet:&scaleset.RunnerScaleSet{ID:7,Name:probeLabel,RunnerGroupID:1},MessageQueueURL:testQueue,MessageQueueAccessToken:"synthetic"},gate:g,msg:probeMessage()}
 j,err:=createJobSlot(journalRoot(t),jobJournalRecord{Version:1,RepositoryID:jobProbeRepoID,SetID:7,RunID:99,Label:probeLabel,Commit:reviewedSHA,Phase:"reserved",APICreation:true,SetAPIVerified:true,DispatchAPIVerified:true})
 if err!=nil{t.Fatal(err)}
 read:=func(context.Context,int64,string)(poc.JobRunRead,error){return admissionEvidence(),nil}
 if acquireSingleJobJournaled(ctx,p,g,h,read,reviewedSHA,j)!=nil || p.bindRunner(5,probeRunner)!=nil{t.Fatal("acquisition fixture")}
 // JIT wire ownership is covered separately; construct its final disk
 // and memory state for isolated handoff tests.
 n:=j.record;n.Phase="jit_verified";n.JITAPIVerified=true;n.RunnerID=5
 if j.write(n)!=nil{t.Fatal("JIT fixture")}
 c:=&jobJITCredential{journal:j,probe:p,gate:g,runnerID:5,value:strings.Repeat("x",jobJITMax)}
 j.credential=c
 return j,p,g,c
}

func TestJournaledJobHandoff(t *testing.T){
 for _,tc:=range []struct{name string;calls int;phase string;burn,want bool}{
  {"success",1,"handoff_delivered",true,true},
  {"no approval",0,"jit_verified",false,false},
  {"wrong SHA",0,"jit_verified",false,false},
  {"copied credential",0,"jit_verified",false,false},
  {"wrong runner",0,"jit_verified",false,false},
  {"unverified JIT",0,"jit_verified",false,false},
  {"discarded credential",0,"jit_verified",false,false},
  {"cancelled before intent",0,"jit_verified",false,false},
  {"intent write fails",0,"jit_verified",true,false},
  {"consumer error",1,"launch_intent",true,false},
  {"short read",1,"launch_intent",true,false},
  {"no EOF",1,"launch_intent",true,false},
  {"cancelled during handoff",1,"launch_intent",true,false},
  {"final write fails",1,"launch_intent",true,false},
 }{t.Run(tc.name,func(t *testing.T){
  j,p,g,c:=launchFixture(t)
  secret:=c.value
  ctx,cancel:=context.WithCancel(context.Background());defer cancel()
  arg:=c;sha:=reviewedSHA
  switch tc.name{
  case "wrong SHA":sha=strings.Repeat("a",40)
  case "copied credential":copy:=*c;arg=&copy
  case "wrong runner":c.runnerID=6
  case "unverified JIT":j.record.JITAPIVerified=false
  case "discarded credential":c.discard()
  case "cancelled before intent":cancel()
  case "intent write fails","final write fails":
   seq:="000005.json";if tc.name=="final write fails"{seq="000006.json"}
   if os.WriteFile(filepath.Join(j.dir,seq),[]byte("existing"),0600)!=nil{t.Fatal("fixture")}
  }
  calls:=0
  consume:=func(_ context.Context,r io.Reader)error{
   calls++
   n:=journalRead(t,j.dir,5)
   if n.Phase!="launch_intent" || n.RunnerID!=5 || c.value!="" || j.credential!=nil{t.Error("handoff before durable intent/burn")}
   if tc.name=="consumer error"{return errors.New(secret)}
   if tc.name=="short read"{b:=make([]byte,1);_,err:=io.ReadFull(r,b);return err}
   if tc.name=="no EOF"{_,err:=io.CopyN(io.Discard,r,int64(len(secret)+1));return err}
   raw,err:=io.ReadAll(r)
   if err!=nil || string(raw)!=secret+"\n"{t.Error("invalid frame")}
   if tc.name=="cancelled during handoff"{cancel()}
   return err
  }
  err:=handoffSingleJobJournaled(ctx,j,p,g,sha,arg,consume,tc.name!="no approval")
  if (err==nil)!=tc.want || calls!=tc.calls || j.record.Phase!=tc.phase || j.record.HandoffDelivered!=tc.want{
   t.Fatalf("unexpected handoff: success=%v calls=%d phase=%s",err==nil,calls,j.record.Phase)
  }
  if err!=nil && strings.Contains(err.Error(),secret){t.Fatal("secret leaked")}
  if tc.burn{
   if c.value!="" || j.credential!=nil || p.quarantined==tc.want{t.Fatal("credential not burned or incorrect quarantine")}
   if handoffSingleJobJournaled(context.Background(),j,p,g,reviewedSHA,c,consume,true)==nil || calls!=tc.calls{t.Fatal("handoff replay")}
   if _,err:=reserveBeforeCreation(filepath.Dir(j.dir),probeLabel,reviewedSHA);err==nil{t.Fatal("restart reservation reused")}
  }
  if tc.want{
   n:=journalRead(t,j.dir,6)
   if !n.HandoffDelivered || n.Phase!="handoff_delivered"{t.Fatal("missing transfer record")}
   cp:=jobEventCheckpoint{RunID:99,RequestID:42,MessageID:1}
   if j.checkpoint(context.Background(),p,g,reviewedSHA,cp)==nil{t.Fatal("transfer incorrectly enabled ACK")}
  }
  entries,err:=os.ReadDir(j.dir);if err!=nil{t.Fatal(err)}
  for _,entry:=range entries{
   raw,err:=os.ReadFile(filepath.Join(j.dir,entry.Name()))
   if err!=nil || strings.Contains(string(raw),secret){t.Fatal("credential persisted")}
  }
 })}
}
