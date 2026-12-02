package sdk

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "net/http"
 "strconv"
 "sync"

 "github.com/actions/scaleset"
)

// The SDK ignores unknown inner event types. Inspect the bounded wire envelope
// before acknowledging it. Keep the strict P00 subset: at most one event of
// each known kind, with assigned/start/completion in that order.
type jobEventBatch struct{
 MessageID int `json:"messageId"`
 MessageType string `json:"messageType"`
 Body string `json:"body"`
 Statistics *scaleset.RunnerScaleSetStatistic `json:"statistics"`
}
func decodeJobEventBatch(raw []byte,after int)(*scaleset.RunnerScaleSetMessage,error){
 deny:=errors.New("unrecognized job event batch; retain resources")
 var w jobEventBatch
 if len(raw)>1<<20 || json.Unmarshal(raw,&w)!=nil || w.MessageID<=after ||
  w.MessageType!="RunnerScaleSetJobMessages" || w.Statistics==nil || !completeAdmissionStatistics(raw){return nil,deny}
 var items []json.RawMessage
 if w.Body=="" || json.Unmarshal([]byte(w.Body),&items)!=nil || items==nil || len(items)>3{return nil,deny}
 m:=&scaleset.RunnerScaleSetMessage{MessageID:w.MessageID,Statistics:w.Statistics}
 last:=0
 for _,item:=range items{
  var typ scaleset.JobMessageType
  if json.Unmarshal(item,&typ)!=nil{return nil,deny}
  n:=0
  switch typ.MessageType{
  case scaleset.MessageTypeJobAssigned:
   n=1;var x scaleset.JobAssigned
   if json.Unmarshal(item,&x)!=nil{return nil,deny};m.JobAssignedMessages=append(m.JobAssignedMessages,&x)
  case scaleset.MessageTypeJobStarted:
   n=2;var x scaleset.JobStarted
   if json.Unmarshal(item,&x)!=nil{return nil,deny};m.JobStartedMessages=append(m.JobStartedMessages,&x)
  case scaleset.MessageTypeJobCompleted:
   n=3;var x scaleset.JobCompleted
   if json.Unmarshal(item,&x)!=nil{return nil,deny};m.JobCompletedMessages=append(m.JobCompletedMessages,&x)
  default:return nil,deny
  }
  if n<=last{return nil,deny};last=n
 }
 return m,nil
}

type jobEventCheckpoint struct{
 RunID int64 `json:"run_id"`
 RequestID int64 `json:"request_id"`
 MessageID int `json:"message_id"`
 Assigned bool `json:"assigned"`
 Started bool `json:"started"`
 Completed bool `json:"completed"`
}
// The Unix P00 journal implements this disk persistence boundary. Offline
// fixtures may use synthetic callbacks; live use requires the durable saver.
// A checkpoint means processed, NOT acknowledged; ambiguous ack never replayed.
type saveJobCheckpoint func(context.Context,jobEventCheckpoint)error

type jobEventState struct{
 p *singleJobProbe
 assigned bool
 cursor int
 pending int
 quarantined bool
}
func newJobEventState(p *singleJobProbe)(*jobEventState,error){
 if p==nil || p.quarantined || !p.acquired || p.admissionMessageID<=0 || p.requestID<=0{
  return nil,errors.New("confirmed acquisition message required")
 }
 return &jobEventState{p:p,pending:p.admissionMessageID},nil
}
func(s *jobEventState)fail()error{
 s.quarantined=true;s.p.quarantined=true
 return errors.New("job event outcome unknown; retain resources")
}
func(s *jobEventState)checkpoint()jobEventCheckpoint{
 return jobEventCheckpoint{RunID:s.p.runID,RequestID:s.p.requestID,MessageID:s.pending,Assigned:s.assigned,Started:s.p.started,Completed:s.p.completed}
}
func(s *jobEventState)process(m *scaleset.RunnerScaleSetMessage)error{
 if s.quarantined || s.p.quarantined || s.pending!=0 || s.p.completed || m==nil || m.MessageID<=s.cursor ||
  m.Statistics==nil || len(m.JobAvailableMessages)!=0 || len(m.JobAssignedMessages)>1 ||
  len(m.JobStartedMessages)>1 || len(m.JobCompletedMessages)>1{return s.fail()}
 st:=m.Statistics
 if st.TotalAvailableJobs!=0 || st.TotalAcquiredJobs<0 || st.TotalAcquiredJobs>1 ||
  st.TotalAssignedJobs<0 || st.TotalAssignedJobs>1 || st.TotalRunningJobs<0 || st.TotalRunningJobs>1 ||
  st.TotalRegisteredRunners<0 || st.TotalRegisteredRunners>1 || st.TotalBusyRunners<0 ||
  st.TotalBusyRunners>st.TotalRegisteredRunners || st.TotalIdleRunners<0 ||
  st.TotalIdleRunners>st.TotalRegisteredRunners-st.TotalBusyRunners{return s.fail()}
 if len(m.JobAssignedMessages)==1{
  j:=m.JobAssignedMessages[0]
  if j==nil || !s.p.matches(j.JobMessageBase) || j.RunnerRequestID!=s.p.requestID || j.JobID!=s.p.jobID{return s.fail()}
  s.assigned=true
 }
 if len(m.JobStartedMessages)==1{
  if !s.assigned || s.p.observeStarted(m.JobStartedMessages[0])!=nil{return s.fail()}
 }
 if len(m.JobCompletedMessages)==1{
  if !s.assigned || s.p.observeCompleted(m.JobCompletedMessages[0])!=nil{return s.fail()}
 }
 s.pending=m.MessageID
 return nil
}

// Isolated post-acquisition transport. Never permits job acquisition,
// refresh, JIT, resource deletion, or process control. One poll per cursor
// (bounded total), one exact acknowledgement per processed message.
// Attached to the existing SDK Session only after verified acquisition;
// the full lifecycle is still offline until a job-capable supervisor exists.
type jobEventTransport struct{
 mu sync.Mutex
 next http.RoundTripper
 session *singleJobTransport
 state *jobEventState
 pollCount int
 pollLimit int
 pollSent,ackSent,ackOK bool
 ackID int
 pendingWire *scaleset.RunnerScaleSetMessage
}
func newJobEventTransport(next http.RoundTripper,g *singleJobTransport,s *jobEventState)(*jobEventTransport,error){
 if next==nil || g==nil || s==nil || s.p.quarantined || g.label!=s.p.label ||
  !g.acquisitionConfirmed(s.p) || s.pending!=s.p.admissionMessageID{return nil,errors.New("event transport prerequisites missing")}
 return &jobEventTransport{next:next,session:g,state:s,pollLimit:12},nil
}
func(t *jobEventTransport)RoundTrip(r *http.Request)(*http.Response,error){
 t.mu.Lock();defer t.mu.Unlock()
 deny:=errors.New("job event transport denied or outcome unknown")
 if r==nil || r.Context().Err()!=nil || t.state.quarantined || t.state.p.quarantined || !safeJobRequest(r) ||
  !exactHeader(r.Header,"Authorization","Bearer "+t.session.token){return nil,deny}
 q,err:=jobServiceURL(t.session.queue);if err!=nil{return nil,deny}
 if r.Method=="DELETE" && t.ackID>0 && !t.ackSent && t.ackID==t.state.pending{
  q.Path=fmt.Sprintf("%s/%d",q.Path,t.ackID)
  if r.URL.String()!=q.String() || !exactHeader(r.Header,"Content-Type","application/json") || !exactBody(r,nil){return nil,deny}
  t.ackSent=true
  resp,err:=t.next.RoundTrip(r)
  if err!=nil || resp==nil || resp.StatusCode!=http.StatusNoContent{
   if resp!=nil && resp.Body!=nil{_ = resp.Body.Close()};_ = t.state.fail();return nil,deny
  }
  t.ackOK=true
  return resp,nil
 }
 if r.Method!="GET" || t.state.cursor<=0 || t.state.pending!=0 || t.state.p.completed ||
  t.pollSent || t.pollCount>=t.pollLimit || !exactHeader(r.Header,scaleset.HeaderScaleSetMaxCapacity,"1") || !exactBody(r,nil){return nil,deny}
 v:=q.Query();v.Set("lastMessageId",strconv.Itoa(t.state.cursor));q.RawQuery=v.Encode()
 if r.URL.String()!=q.String(){return nil,deny}
 t.pollSent=true;t.pollCount++
 resp,err:=t.next.RoundTrip(r)
 if err!=nil || resp==nil || resp.Body==nil || resp.StatusCode!=http.StatusOK{
  if resp!=nil && resp.Body!=nil{_ = resp.Body.Close()}
  // No-message/timeout also ends this bounded probe; no automatic poll replay.
  _ = t.state.fail();return nil,deny
 }
 b,err:=io.ReadAll(io.LimitReader(resp.Body,(1<<20)+1));_ = resp.Body.Close()
 if err!=nil{_ = t.state.fail();return nil,deny}
 m,err:=decodeJobEventBatch(b,t.state.cursor);if err!=nil{_ = t.state.fail();return nil,deny}
 t.pendingWire=m
 resp.Body=io.NopCloser(bytes.NewReader(b))
 return resp,nil
}
type jobEventAcker interface{
 DeleteMessage(context.Context,int)error
 Session()scaleset.RunnerScaleSetSession
}
var _ jobEventAcker=(*scaleset.MessageSessionClient)(nil)

// Consume the validated wire batch, not a caller-supplied decoded message.
// The serialized caller must not concurrently poll/ack or change probe state.
func(t *jobEventTransport)processPolled()error{
 t.mu.Lock();defer t.mu.Unlock()
 if !t.pollSent || t.pendingWire==nil{return t.state.fail()}
 m:=t.pendingWire;t.pendingWire=nil
 return t.state.process(m)
}
func(t *jobEventTransport)ack(ctx context.Context,h jobEventAcker,save saveJobCheckpoint)error{
 t.mu.Lock()
 if h==nil || save==nil || t.state.quarantined || t.state.p.quarantined || t.state.pending<=0 ||
  t.ackID!=0 || !t.session.matchesSession(h.Session()){
  err:=t.state.fail();t.mu.Unlock();return err
 }
 cp:=t.state.checkpoint()
 // Persist before any deletion from the message queue.
 if err:=save(ctx,cp);err!=nil{err=t.state.fail();t.mu.Unlock();return err}
 t.ackID=cp.MessageID
 t.mu.Unlock()
 err:=h.DeleteMessage(ctx,cp.MessageID)
 t.mu.Lock();defer t.mu.Unlock()
 if err!=nil || !t.ackSent || !t.ackOK || !t.session.matchesSession(h.Session()){return t.state.fail()}
 t.state.cursor=cp.MessageID;t.state.pending=0
 t.ackID=0;t.ackSent=false;t.ackOK=false;t.pollSent=false
 return nil
}
