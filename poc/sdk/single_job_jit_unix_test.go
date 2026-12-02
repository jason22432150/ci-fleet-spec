//go:build darwin || linux

package sdk

import (
 "context"
 "encoding/json"
 "errors"
 "net/http"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/actions/scaleset"
 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func TestJournaledJobJIT(t *testing.T){
 for _,tc:=range []struct{name string;posts,gets int;phase string;want bool}{
  {"success",1,1,"jit_verified",true},
  {"not approved",0,0,"acquired",false},
  {"caller IDs",0,0,"acquired",false},
  {"intent write fails",0,0,"acquired",false},
  {"scope denied",0,0,"jit_intent",false},
  {"run changed",0,0,"jit_intent",false},
  {"set busy",0,0,"jit_intent",false},
  {"name collision",0,0,"jit_intent",false},
  {"ambiguous JIT",1,0,"jit_intent",false},
  {"wrong runner set",1,0,"jit_intent",false},
  {"invalid config",1,0,"jit_intent",false},
  {"receipt write fails",1,0,"jit_intent",false},
  {"wrong GET runner",1,1,"jit_received",false},
  {"final scope changed",1,1,"jit_received",false},
  {"final write fails",1,1,"jit_received",false},
 }{t.Run(tc.name,func(t *testing.T){
  ctx:=context.Background()
  p,_:=newSingleJobProbe(99,probeLabel);g,_:=testJobGate(t,200)
  h:=&admissionSession{s:scaleset.RunnerScaleSetSession{SessionID:[16]byte{1},RunnerScaleSet:&scaleset.RunnerScaleSet{ID:7,Name:probeLabel,RunnerGroupID:1},MessageQueueURL:testQueue,MessageQueueAccessToken:"synthetic"},gate:g,msg:probeMessage()}
  verified:=tc.name!="caller IDs"
  j,err:=createJobSlot(journalRoot(t),jobJournalRecord{Version:1,RepositoryID:jobProbeRepoID,SetID:7,RunID:99,Label:probeLabel,Commit:reviewedSHA,Phase:"reserved",APICreation:verified,SetAPIVerified:verified,DispatchAPIVerified:verified})
  if err!=nil{t.Fatal(err)}
  read:=func(context.Context,int64,string)(poc.JobRunRead,error){return admissionEvidence(),nil}
  if acquireSingleJobJournaled(ctx,p,g,h,read,reviewedSHA,j)!=nil{t.Fatal("acquisition fixture failed")}
  for name,seq:=range map[string]string{"intent write fails":"000004.json","receipt write fails":"000005.json","final write fails":"000006.json"}{
   if tc.name==name && os.WriteFile(filepath.Join(j.dir,seq),[]byte("existing"),0600)!=nil{t.Fatal("fixture")}
  }
  posts,gets,checks:=0,0,0
  check:=func(_ context.Context,token string)error{
   checks++
   if token!="installation" || tc.name=="scope denied" || tc.name=="final scope changed" && checks==3{return errors.New("denied")}
   return nil
  }
  read=func(_ context.Context,id int64,sha string)(poc.JobRunRead,error){
   e:=admissionEvidence()
   if id!=99 || sha!=reviewedSHA{t.Error("wrong provenance identity")}
   if tc.name=="run changed"{e.HeadSHA=strings.Repeat("a",40)}
   return e,nil
  }
  const secret="synthetic-opaque-jit-secret"
  rt:=jobRT(func(r *http.Request)(*http.Response,error){
   if r.Body!=nil{_ = r.Body.Close()}
   switch r.URL.String(){
   case sandboxRegistrationURL:return syntheticResponse(201,map[string]any{"token":"registration","expires_at":time.Now().Add(time.Hour)}),nil
   case adminRegistrationURL:return syntheticResponse(200,map[string]any{"url":testBase,"token":syntheticAdminJWT()}),nil
   case testBase+serviceSetPath+"?api-version=6.0-preview&runnerGroupId=1":
    s:=plannedJobSet(probeLabel);s.ID=7;s.Statistics=&scaleset.RunnerScaleSetStatistic{TotalAcquiredJobs:1}
    if tc.name=="set busy"{s.Statistics.TotalRunningJobs=1}
    return syntheticResponse(200,map[string]any{"count":1,"value":[]*scaleset.RunnerScaleSet{s}}),nil
   case testBase+jobRunnerPath+"?agentName="+probeRunner+"&api-version=6.0-preview":
    if tc.name=="name collision"{return syntheticResponse(200,map[string]any{"count":1,"value":[]scaleset.RunnerReference{{ID:5,Name:probeRunner,RunnerScaleSetID:7}}}),nil}
    return syntheticResponse(200,map[string]any{"count":0,"value":[]int{}}),nil
   case testBase+serviceSetPath+"/7/generatejitconfig?api-version=6.0-preview":
    posts++
    if r.Method!="POST" || r.GetBody!=nil || j.record.Phase!="jit_intent" || j.record.Sequence!=4{t.Error("unsafe JIT POST")}
    if tc.name=="ambiguous JIT"{return nil,errors.New(secret)}
    ref:=&scaleset.RunnerReference{ID:5,Name:probeRunner,RunnerScaleSetID:7}
    if tc.name=="wrong runner set"{ref.RunnerScaleSetID=8}
    v:=secret;if tc.name=="invalid config"{v="bad\nframe"}
    return syntheticResponse(200,scaleset.RunnerScaleSetJitRunnerConfig{Runner:ref,EncodedJITConfig:v}),nil
   case testBase+jobRunnerPath+"/5?api-version=6.0-preview":
    gets++
    if j.record.Phase!="jit_received" || j.record.RunnerID!=5{t.Error("GET before receipt")}
    ref:=scaleset.RunnerReference{ID:5,Name:probeRunner,RunnerScaleSetID:7}
    if tc.name=="wrong GET runner"{ref.ID=6}
    return syntheticResponse(200,ref),nil
   default:t.Error("unexpected endpoint");return syntheticResponse(500,nil),nil
   }
  })
  cred,err:=issueSingleJobJITJournaled(ctx,j,p,g,reviewedSHA,rt,"installation",check,read,tc.name!="not approved")
  if (err==nil)!=tc.want || (cred!=nil)!=tc.want || posts!=tc.posts || gets!=tc.gets ||
   j.record.Phase!=tc.phase || j.record.JITAPIVerified!=tc.want{t.Fatalf("unexpected JIT result: success=%v posts=%d gets=%d phase=%s",err==nil,posts,gets,j.record.Phase)}
  if err!=nil && strings.Contains(err.Error(),secret){t.Fatal("secret in error")}
  if tc.want{
   if cred.value!=secret || cred.journal!=j || cred.runnerID!=5 || p.runnerID!=5{t.Fatal("credential not bound")}
   n:=journalRead(t,j.dir,6)
   if !n.JITAPIVerified || n.RunnerID!=5 || n.RequestID!=42{t.Fatal("wrong final journal")}
   cred.discard();if cred.value!=""{t.Fatal("credential not discarded")}
  }
  if tc.phase!="acquired"{
   if _,err:=issueSingleJobJITJournaled(ctx,j,p,g,reviewedSHA,rt,"installation",check,read,true);err==nil || posts!=tc.posts || gets!=tc.gets{t.Fatal("JIT replay")}
  }
  entries,err:=os.ReadDir(j.dir);if err!=nil{t.Fatal(err)}
  for _,entry:=range entries{
   raw,err:=os.ReadFile(filepath.Join(j.dir,entry.Name()))
   if err!=nil || strings.Contains(string(raw),secret){t.Fatal("secret persisted")}
   if string(raw)!="existing"{var n jobJournalRecord;if json.Unmarshal(raw,&n)!=nil{t.Fatal("invalid record")}}
  }
 })}
}
