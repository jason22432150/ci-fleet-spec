package sdk

import(
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "net/http"
 "strings"
 "testing"
 "time"

 "github.com/actions/scaleset"
)

func TestSDKJobPhaseHandoff(t *testing.T){
 for _,tc:=range []struct{name string;wrongSession,checkpointFail,ackFail,unknownEvent,missingStats bool}{
  {name:"success"},
  {name:"wrong session",wrongSession:true},
  {name:"checkpoint failure",checkpointFail:true},
  {name:"ambiguous ack",ackFail:true},
  {name:"unknown event",unknownEvent:true},
  {name:"missing event stats",missingStats:true},
 }{t.Run(tc.name,func(t *testing.T){
  ctx:=context.Background()
  calls,saves:=0,0
  admin:=syntheticAdminJWT()
  wire:=eventWire(2,assignedEvent(),startedEvent(),completedEvent())
  if tc.unknownEvent{wire=eventWire(2,map[string]string{"messageType":"Unknown"})}
  if tc.missingStats{
   var m map[string]any;_ = json.Unmarshal(wire,&m);delete(m["statistics"].(map[string]any),"totalRunningJobs");wire,_=json.Marshal(m)
  }
  rt:=jobRT(func(r *http.Request)(*http.Response,error){
   calls++
   if r.Body!=nil{_ = r.Body.Close()}
   switch r.URL.String(){
   case sandboxRegistrationURL:
    return syntheticResponse(201,map[string]any{"token":"registration","expires_at":time.Now().Add(time.Hour)}),nil
   case adminRegistrationURL:
    return syntheticResponse(200,map[string]any{"url":testBase,"token":admin}),nil
   case testBase+serviceSetPath+"?api-version=6.0-preview&runnerGroupId=1":
    return syntheticResponse(200,map[string]any{"count":1,"value":[]scaleset.RunnerScaleSet{{ID:7,Name:probeLabel,RunnerGroupID:1,RunnerSetting:scaleset.RunnerSetting{DisableUpdate:true},Statistics:&scaleset.RunnerScaleSetStatistic{}}}}),nil
   case testBase+serviceSetPath+"/7/sessions?api-version=6.0-preview":
    return syntheticResponse(200,scaleset.RunnerScaleSetSession{SessionID:[16]byte{1},OwnerName:"ci-fleet-p00-"+strings.TrimPrefix(probeLabel,"ci-fleet-p00-job-"),RunnerScaleSet:&scaleset.RunnerScaleSet{ID:7,Name:probeLabel,RunnerGroupID:1},Statistics:&scaleset.RunnerScaleSetStatistic{},MessageQueueURL:testQueue,MessageQueueAccessToken:"synthetic"}),nil
   case testQueue:
    var v any;_ = json.Unmarshal(admissionTestWire(),&v);return syntheticResponse(200,v),nil
   case testAcquire:
    return syntheticResponse(200,map[string]any{"count":1,"value":[]int64{42}}),nil
   case testQueue+"/1",testQueue+"/2":
    if r.Method!="DELETE" || saves==0{t.Error("ack not checkpointed")}
    if tc.ackFail{return nil,errors.New("synthetic ambiguous")}
    return syntheticResponse(204,nil),nil
   case testQueue+"?lastMessageId=1":
    var v any;_ = json.Unmarshal(wire,&v);return syntheticResponse(200,v),nil
   default:t.Error("unexpected forwarded request");return syntheticResponse(500,map[string]any{}),nil
   }
  })
  h,g,err:=bootstrapSingleJobSession(ctx,rt,"installation",probeLabel,7,true)
  if err!=nil{t.Fatal("bootstrap")}
  p,_:=newSingleJobProbe(99,probeLabel)
  if _,err=g.beginEvents(p,h);err==nil{t.Fatal("phase before acquisition")}
  m,err:=h.GetMessage(ctx,0,1)
  if err!=nil || g.authorize(p,m,true,reviewedSHA,verifiedRun(),reviewedJobWorkflow)!=nil || p.acquire(ctx,h,true,m)!=nil || p.bindRunner(5,probeRunner)!=nil{t.Fatal("admission")}
  if tc.wrongSession{
   other:=&admissionSession{s:h.Session()};other.s.MessageQueueAccessToken="other"
   if _,err:=g.beginEvents(p,other);err==nil || calls!=6{t.Fatal("wrong session accepted")}
   return
  }
  e,err:=g.beginEvents(p,h)
  if err!=nil{t.Fatal("phase switch")}
  if _,err:=g.beginEvents(p,h);err==nil{t.Fatal("second phase switch")}
  if _,err:=h.AcquireJobs(ctx,[]int64{42});err==nil || calls!=6{t.Fatal("acquire after switch")}
  if err:=h.DeleteMessage(ctx,1);err==nil || calls!=6{t.Fatal("uncheckpointed ack")}
  save:=func(_ context.Context,cp jobEventCheckpoint)error{
   saves++
   if cp.RunID!=99 || cp.RequestID!=42 || cp.MessageID!=saves{return fmt.Errorf("bad checkpoint")}
   if tc.checkpointFail{return errors.New("synthetic disk")}
   return nil
  }
  err=e.ack(ctx,h,save)
  if tc.checkpointFail || tc.ackFail{
   expected:=6;if tc.ackFail{expected=7}
   if err==nil || !p.quarantined || calls!=expected{t.Fatal("unsafe initial ack")}
   if e.ack(ctx,h,save)==nil || calls!=expected{t.Fatal("ack replay")}
   return
  }
  if err!=nil || calls!=7{t.Fatal("initial ack")}
  err=e.poll(ctx,h)
  if tc.unknownEvent || tc.missingStats{
   if err==nil || !p.quarantined || calls!=8{t.Fatal("unsafe event")}
   return
  }
  if err!=nil || !p.completed || calls!=8{t.Fatal("completion poll")}
  if err=e.ack(ctx,h,save);err!=nil || calls!=9 || saves!=2{t.Fatal("terminal ack")}
  if _,err=h.GetMessage(ctx,2,1);err==nil || calls!=9{t.Fatal("post-completion poll")}
 })}
}
