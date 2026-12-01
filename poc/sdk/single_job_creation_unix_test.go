//go:build darwin || linux

package sdk

import (
 "context"
 "encoding/json"
 "errors"
 "net/http"
 "os"
 "path/filepath"
 "testing"
 "time"

 "github.com/actions/scaleset"
)

func TestJournaledSetCreation(t *testing.T){
 for _,tc:=range []struct{name string;posts,gets,scope int;phase string;success bool}{
  {"success",1,1,3,"set_created",true},
  {"not approved",0,0,0,"pre_create",false},
  {"scope denied",0,0,1,"create_intent",false},
  {"nonempty list",0,0,1,"create_intent",false},
  {"missing list",0,0,1,"create_intent",false},
  {"scope changed",0,0,2,"create_intent",false},
  {"ambiguous create",1,0,2,"create_intent",false},
  {"wrong create identity",1,0,2,"create_intent",false},
  {"receipt write fails",1,0,2,"create_intent",false},
  {"busy set",1,1,2,"set_create_received",false},
  {"missing counter",1,1,2,"set_create_received",false},
  {"wrong GET ID",1,1,2,"set_create_received",false},
  {"post-read scope changed",1,1,3,"set_create_received",false},
  {"confirmation write fails",1,1,3,"set_create_received",false},
 }{t.Run(tc.name,func(t *testing.T){
  ctx:=context.Background()
  j,err:=reserveBeforeCreation(journalRoot(t),probeLabel,reviewedSHA);if err!=nil{t.Fatal(err)}
  posts,gets,checks:=0,0,0
  check:=func(_ context.Context,token string)error{
   checks++
   if token!="installation" || tc.name=="scope denied" || (tc.name=="scope changed" && checks==2) ||
    (tc.name=="post-read scope changed" && checks==3){return errors.New("scope denied")}
   return nil
  }
  if tc.name=="receipt write fails" || tc.name=="confirmation write fails"{
   seq:="000003.json";if tc.name=="confirmation write fails"{seq="000004.json"}
   if os.WriteFile(filepath.Join(j.dir,seq),[]byte("existing"),0600)!=nil{t.Fatal("fixture")}
  }
  rt:=jobRT(func(r *http.Request)(*http.Response,error){
   if r.Body!=nil{_ = r.Body.Close()}
   switch r.URL.String(){
   case sandboxRegistrationURL:
    return syntheticResponse(201,map[string]any{"token":"registration","expires_at":time.Now().Add(time.Hour)}),nil
   case adminRegistrationURL:
    return syntheticResponse(200,map[string]any{"url":testBase,"token":syntheticAdminJWT()}),nil
   case testBase+serviceSetPath+"?api-version=6.0-preview&runnerGroupId=1":
    if tc.name=="missing list"{return syntheticResponse(200,map[string]any{"count":0}),nil}
    if tc.name=="nonempty list"{return syntheticResponse(200,map[string]any{"count":1,"value":[]int{1}}),nil}
    return syntheticResponse(200,map[string]any{"count":0,"value":[]int{}}),nil
   case testBase+serviceSetPath+"?api-version=6.0-preview":
    posts++
    if j.record.Phase!="create_intent" || j.record.Sequence!=2 || r.GetBody!=nil{t.Error("create before durable intent or replayable body")}
    if tc.name=="ambiguous create"{return nil,errors.New("unknown")}
    s:=plannedJobSet(probeLabel);s.ID=7
    if tc.name=="wrong create identity"{s.Name="wrong"}
    return syntheticResponse(200,s),nil
   case testBase+serviceSetPath+"/7?api-version=6.0-preview":
    gets++
    if j.record.Phase!="set_create_received" || j.record.SetID!=7{t.Error("GET before receipt")}
    s:=plannedJobSet(probeLabel);s.ID=7;s.Statistics=&scaleset.RunnerScaleSetStatistic{}
    if tc.name=="wrong GET ID"{s.ID=8}
    if tc.name=="busy set"{s.Statistics.TotalBusyRunners=1}
    if tc.name=="missing counter"{
     raw,_:=json.Marshal(s);var v map[string]any;_ = json.Unmarshal(raw,&v)
     delete(v["statistics"].(map[string]any),"totalBusyRunners")
     return syntheticResponse(200,v),nil
    }
    return syntheticResponse(200,s),nil
   default:t.Error("unexpected request");return syntheticResponse(500,nil),nil
   }
  })
  err=createSingleJobSetJournaled(ctx,j,rt,"installation",check,tc.name!="not approved")
  if (err==nil)!=tc.success || posts!=tc.posts || gets!=tc.gets || checks!=tc.scope ||
   j.record.Phase!=tc.phase || j.record.SetAPIVerified!=tc.success{
   t.Fatalf("unexpected result: success=%v posts=%d gets=%d scope=%d phase=%s",err==nil,posts,gets,checks,j.record.Phase)
  }
  if tc.name!="not approved"{
   if createSingleJobSetJournaled(ctx,j,rt,"installation",check,true)==nil || posts!=tc.posts || gets!=tc.gets{t.Fatal("creation replay")}
   if j.creationStep(ctx,"set_created",7,0)==nil || j.creationStep(ctx,"dispatch_intent",7,0)==nil{t.Fatal("caller ID bypass")}
  }
  if tc.success{
   raw,err:=os.ReadFile(filepath.Join(j.dir,"000004.json"));var n jobJournalRecord
   if err!=nil || json.Unmarshal(raw,&n)!=nil || !n.SetAPIVerified || n.SetID!=7 || n.RunID!=0{t.Fatal("missing final persisted proof")}
  }
 })}
}
