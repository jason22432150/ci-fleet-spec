//go:build darwin || linux

package sdk

import (
 "context"
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/actions/scaleset"
 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func TestJournaledPreDispatchSession(t *testing.T){
 for _,tc:=range []struct{name string;posts int;phase string;want bool}{
  {"success",1,"session_ready",true},
  {"no approval",0,"set_created",false},
  {"scope denied",0,"session_intent",false},
  {"intent write fails",0,"set_created",false},
  {"busy set",0,"session_intent",false},
  {"missing counter",0,"session_intent",false},
  {"wrong label",0,"session_intent",false},
  {"scope changed",0,"session_intent",false},
  {"ambiguous session",1,"session_intent",false},
  {"wrong owner",1,"session_intent",false},
  {"missing session counter",1,"session_intent",false},
  {"final scope changed",1,"session_intent",false},
  {"final write fails",1,"session_intent",false},
 }{t.Run(tc.name,func(t *testing.T){
  ctx:=context.Background()
  j,err:=createJobSlot(journalRoot(t),jobJournalRecord{Version:1,RepositoryID:jobProbeRepoID,SetID:7,Label:probeLabel,Commit:reviewedSHA,Phase:"set_created",APICreation:true,SetAPIVerified:true,SessionRequired:true})
  if err!=nil{t.Fatal(err)}
  for name,seq:=range map[string]string{"intent write fails":"000002.json","final write fails":"000003.json"}{
   if tc.name==name && os.WriteFile(filepath.Join(j.dir,seq),[]byte("existing"),0600)!=nil{t.Fatal("fixture")}
  }
  checks,posts,polls,dispatches:=0,0,0,0
  check:=func(_ context.Context,token string)error{
   checks++
   if token!="installation" || tc.name=="scope denied" || tc.name=="scope changed" && checks==2 || tc.name=="final scope changed" && checks==3{return errors.New("scope denied")}
   return nil
  }
  read:=func(context.Context,int64,string)(poc.JobRunRead,error){return admissionEvidence(),nil}
  pre:=func(context.Context,string,string,string)([]byte,error){return reviewedJobWorkflow,nil}
  rt:=jobRT(func(r *http.Request)(*http.Response,error){
   if r.Body!=nil{_ = r.Body.Close()}
   switch r.URL.String(){
   case sandboxRegistrationURL:return syntheticResponse(201,map[string]any{"token":"registration","expires_at":time.Now().Add(time.Hour)}),nil
   case adminRegistrationURL:return syntheticResponse(200,map[string]any{"url":testBase,"token":syntheticAdminJWT()}),nil
   case testBase+serviceSetPath+"?api-version=6.0-preview&runnerGroupId=1":
    s:=plannedJobSet(probeLabel);s.ID=7;s.Statistics=&scaleset.RunnerScaleSetStatistic{}
    if tc.name=="busy set"{s.Statistics.TotalAvailableJobs=1}
    if tc.name=="wrong label"{s.Labels[0].Name="other"}
    if tc.name=="missing counter"{
     raw,_:=json.Marshal(s);var v map[string]any;_ = json.Unmarshal(raw,&v);delete(v["statistics"].(map[string]any),"totalBusyRunners")
     return syntheticResponse(200,map[string]any{"count":1,"value":[]any{v}}),nil
    }
    return syntheticResponse(200,map[string]any{"count":1,"value":[]*scaleset.RunnerScaleSet{s}}),nil
   case testBase+serviceSetPath+"/7/sessions?api-version=6.0-preview":
    posts++
    if r.Method!="POST" || r.GetBody!=nil || j.record.Phase!="session_intent"{t.Error("unsafe session POST")}
    if tc.name=="ambiguous session"{return nil,errors.New("unknown")}
    owner:="ci-fleet-p00-"+strings.TrimPrefix(probeLabel,"ci-fleet-p00-job-")
    if tc.name=="wrong owner"{owner="other"}
    s:=scaleset.RunnerScaleSetSession{SessionID:[16]byte{1},OwnerName:owner,RunnerScaleSet:&scaleset.RunnerScaleSet{ID:7,Name:probeLabel,RunnerGroupID:1},Statistics:&scaleset.RunnerScaleSetStatistic{},MessageQueueURL:testQueue,MessageQueueAccessToken:"synthetic"}
    if tc.name=="missing session counter"{
     raw,_:=json.Marshal(s);var v map[string]any;_ = json.Unmarshal(raw,&v);delete(v["statistics"].(map[string]any),"totalBusyRunners")
     return syntheticResponse(200,v),nil
    }
    return syntheticResponse(200,s),nil
   case jobDispatchURL:
    dispatches++
    if j.record.Phase!="dispatch_intent"{t.Error("dispatch before durable intent")}
    return syntheticResponse(200,map[string]any{"workflow_run_id":99,"run_url":"https://api.github.com/repos/"+jobProbeOwner+"/"+jobProbeRepo+"/actions/runs/99","html_url":sandboxConfigURL+"/actions/runs/99"}),nil
   case testQueue:
    polls++
    if j.record.Phase!="reserved" || !j.record.DispatchAPIVerified{t.Error("poll before verified dispatch")}
    return &http.Response{StatusCode:200,Header:make(http.Header),Body:io.NopCloser(strings.NewReader(string(admissionTestWire())))},nil
   case testAcquire:return syntheticResponse(200,map[string]any{"count":1,"value":[]int64{42}}),nil
   default:t.Error("unexpected endpoint");return syntheticResponse(500,nil),nil
   }
  })
  dispatch:=func()error{return dispatchSingleJobJournaled(ctx,j,rt,"write-token","read-token",pre,read,true)}
  if dispatch()==nil || dispatches!=0{t.Fatal("dispatch before session")}
  err=bootstrapSingleJobJournaled(ctx,j,rt,"installation",check,tc.name!="no approval")
  if (err==nil)!=tc.want || posts!=tc.posts || j.record.Phase!=tc.phase || j.record.SessionAPIVerified!=tc.want{
   t.Fatalf("unexpected session: success=%v posts=%d phase=%s",err==nil,posts,j.record.Phase)
  }
  if tc.phase!="set_created" && (bootstrapSingleJobJournaled(ctx,j,rt,"installation",check,true)==nil || posts!=tc.posts){t.Fatal("session replay")}
  if !tc.want{
   if dispatch()==nil || dispatches!=0 || polls!=0{t.Fatal("failed session allowed dispatch")}
   return
  }
  raw,err:=os.ReadFile(filepath.Join(j.dir,"000003.json"))
  if err!=nil || strings.Contains(string(raw),"synthetic") || strings.Contains(string(raw),"https://"){t.Fatal("session secret on disk")}
  if _,err:=j.session.GetMessage(ctx,0,1);err==nil || polls!=0{t.Fatal("early poll")}
  if dispatch()!=nil || dispatches!=1 || j.record.Phase!="reserved"{t.Fatal("verified session dispatch failed")}
  p,_:=newSingleJobProbe(99,probeLabel)
  other,_:=testJobGate(t,200)
  if acquireSingleJobJournaled(ctx,p,other,j.session,read,reviewedSHA,j)==nil || polls!=0{t.Fatal("wrong gate admitted")}
  if acquireSingleJobJournaled(ctx,p,j.sessionGate,j.session,read,reviewedSHA,j)!=nil || polls!=1 || j.record.Phase!="acquired"{t.Fatal("bound acquisition failed")}
 })}
}
