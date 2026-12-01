package sdk

import(
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "net/http"
 "testing"

 "github.com/actions/scaleset"
)
func eventWire(id int,items ...any)[]byte{
 if items==nil{items=[]any{}}
 inner,_:=json.Marshal(items)
 raw,_:=json.Marshal(jobEventBatch{MessageID:id,MessageType:"RunnerScaleSetJobMessages",Body:string(inner),Statistics:&scaleset.RunnerScaleSetStatistic{}})
 return raw
}
func eventBase(kind scaleset.MessageType)scaleset.JobMessageBase{
 b:=probeJob();b.MessageType=kind;return b
}
func assignedEvent()*scaleset.JobAssigned{return &scaleset.JobAssigned{JobMessageBase:eventBase(scaleset.MessageTypeJobAssigned)}}
func startedEvent()*scaleset.JobStarted{return &scaleset.JobStarted{JobMessageBase:eventBase(scaleset.MessageTypeJobStarted),RunnerID:5,RunnerName:probeRunner}}
func completedEvent()*scaleset.JobCompleted{return &scaleset.JobCompleted{JobMessageBase:eventBase(scaleset.MessageTypeJobCompleted),RunnerID:5,RunnerName:probeRunner,Result:"succeeded"}}
func TestJobEventWire(t *testing.T){
 for _,tc:=range []struct{name string;raw []byte;want bool}{
  {"known ordered",eventWire(2,assignedEvent(),startedEvent(),completedEvent()),true},
  {"empty stats batch",eventWire(2),true},
  {"unknown",eventWire(2,map[string]string{"messageType":"NewUnknown"}),false},
  {"available",eventWire(2,map[string]string{"messageType":"JobAvailable"}),false},
  {"duplicate",eventWire(2,assignedEvent(),assignedEvent()),false},
  {"reordered",eventWire(2,completedEvent(),startedEvent()),false},
  {"stale",eventWire(1,assignedEvent()),false},
  {"invalid body",[]byte("{}"),false},
 }{t.Run(tc.name,func(t *testing.T){_,err:=decodeJobEventBatch(tc.raw,1);if (err==nil)!=tc.want{t.Fatal("wire decision")}})}
}
func eventProbe(t *testing.T)*singleJobProbe{
 t.Helper()
 p,_:=newSingleJobProbe(99,probeLabel)
 m:=probeMessage();m.MessageID=1
 if p.acquire(context.Background(),&fakeAcquire{result:[]int64{42}},true,m)!=nil || p.bindRunner(5,probeRunner)!=nil{t.Fatal("setup")}
 return p
}
type fakeEventAcker struct{
 g *jobEventTransport
 s scaleset.RunnerScaleSetSession
 calls int
}
func(h *fakeEventAcker)Session()scaleset.RunnerScaleSetSession{return h.s}
func(h *fakeEventAcker)DeleteMessage(_ context.Context,id int)error{
 h.calls++
 _,err:=h.g.RoundTrip(jobReq("DELETE",fmt.Sprintf("%s/%d",testQueue,id),""))
 return err
}
func TestJobEventAcknowledgement(t *testing.T){
 for _,tc:=range []struct{name string;saveFail,ackFail,wrongRunner,unknown,changedSession bool;want bool}{
  {name:"ordered success",want:true},
  {name:"checkpoint failure",saveFail:true},
  {name:"ack ambiguous",ackFail:true},
  {name:"wrong runner",wrongRunner:true},
  {name:"unknown event",unknown:true},
  {name:"changed session",changedSession:true},
 }{t.Run(tc.name,func(t *testing.T){
  p:=eventProbe(t)
  g,_:=testJobGate(t,200);g.acquireSent=true;g.acquireOK=true;g.requestID=42;g.admissionWire=probeMessage()
  s,err:=newJobEventState(p);if err!=nil{t.Fatal(err)}
  calls,saves:=0,0
  wire:=eventWire(2,assignedEvent(),startedEvent(),completedEvent())
  if tc.wrongRunner{x:=startedEvent();x.RunnerID=6;wire=eventWire(2,assignedEvent(),x)}
  if tc.unknown{wire=eventWire(2,map[string]string{"messageType":"Unknown"})}
  rt:=jobRT(func(r *http.Request)(*http.Response,error){
   calls++
   if r.Method=="DELETE"{
    if saves!=calls && calls==1{t.Error("ack before save")}
    if tc.ackFail{return nil,errors.New("synthetic ambiguous")}
    return syntheticResponse(204,nil),nil
   }
   var v any;_ = json.Unmarshal(wire,&v)
   return syntheticResponse(200,v),nil
  })
  e,err:=newJobEventTransport(rt,g,s);if err!=nil{t.Fatal(err)}
  h:=&fakeEventAcker{g:e,s:scaleset.RunnerScaleSetSession{SessionID:[16]byte{1},RunnerScaleSet:&scaleset.RunnerScaleSet{ID:7,Name:probeLabel,RunnerGroupID:1},MessageQueueURL:testQueue,MessageQueueAccessToken:"synthetic"}}
  if tc.changedSession{h.s.MessageQueueAccessToken="other"}
  save:=func(_ context.Context,cp jobEventCheckpoint)error{saves++;if tc.saveFail{return errors.New("disk")};if cp.RunID!=99 || cp.RequestID!=42 || cp.MessageID<=0{t.Error("wrong checkpoint")};return nil}
  if _,err:=e.RoundTrip(jobReq("DELETE",testQueue+"/1",""));err==nil{t.Fatal("unauthorized ack")}
  err=e.ack(context.Background(),h,save)
  if tc.saveFail || tc.ackFail || tc.changedSession{
   if err==nil || !p.quarantined || (tc.saveFail || tc.changedSession)&&calls!=0{t.Fatal("unsafe ack")}
   if e.ack(context.Background(),h,save)==nil{t.Fatal("replay")}
   return
  }
  if err!=nil || s.cursor!=1 || s.pending!=0{t.Fatal("initial ack")}
  if _,err=e.RoundTrip(jobReq("GET",testQueue+"?lastMessageId=1",""));err==nil{err=e.processPolled()}
  if tc.wrongRunner || tc.unknown{
   if err==nil || !p.quarantined || h.calls!=1{t.Fatal("untrusted event accepted")}
   return
  }
  if err!=nil || !p.completed || s.pending!=2{t.Fatal("event processing")}
  if err=e.ack(context.Background(),h,save);err!=nil || s.cursor!=2 || saves!=2 || h.calls!=2 || calls!=3{t.Fatal("terminal ack")}
  if _,err=e.RoundTrip(jobReq("GET",testQueue+"?lastMessageId=2",""));err==nil{t.Fatal("poll after completion")}
 })}
}
