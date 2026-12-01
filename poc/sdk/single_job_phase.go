package sdk

import (
 "context"
 "errors"

 "github.com/actions/scaleset"
)

// Switch the existing SDK HTTP transport, not its session or credentials.
// Serialized controller only. Never switch back or acquire again.
// The caller must hold the exclusive reservation; no live entry point yet.
func(t *singleJobTransport)beginEvents(p *singleJobProbe,h singleJobSession)(*jobEventTransport,error){
 deny:=errors.New("job event phase transition denied; retain resources")
 if t==nil || p==nil || h==nil{return nil,deny}
 t.mu.Lock()
 defer t.mu.Unlock()
 if t.eventPhase!=nil || !t.acquisitionConfirmedLocked(p) || !t.matchesSession(h.Session()){
  return nil,deny
 }
 s,err:=newJobEventState(p)
 if err!=nil{return nil,deny}
 e:=&jobEventTransport{next:t.next,session:t,state:s,pollLimit:12}
 t.eventPhase=e
 return e,nil
}
type jobEventSession interface{
 jobEventAcker
 GetMessage(context.Context,int,int)(*scaleset.RunnerScaleSetMessage,error)
}
var _ jobEventSession=(*scaleset.MessageSessionClient)(nil)

// SDK call traverses the same session transport after the one-way switch.
// Process authenticated wire rather than relying on the SDK's event decoder.
// Serialize poll and ack; checkpoint must be saved before subsequent ack.
func(e *jobEventTransport)poll(ctx context.Context,h jobEventSession)error{
 e.mu.Lock()
 if h==nil || !e.session.matchesSession(h.Session()) || e.state.pending!=0 ||
  e.state.cursor<=0 || e.state.p.completed || e.state.quarantined || e.state.p.quarantined ||
  e.pollSent || e.pollCount>=e.pollLimit{
  err:=e.state.fail();e.mu.Unlock();return err
 }
 cursor:=e.state.cursor
 e.mu.Unlock()
 m,err:=h.GetMessage(ctx,cursor,1)
 if err!=nil || m==nil || !e.session.matchesSession(h.Session()){
  e.mu.Lock();defer e.mu.Unlock();return e.state.fail()
 }
 e.mu.Lock()
 if e.pendingWire==nil || m.MessageID!=e.pendingWire.MessageID{
  err:=e.state.fail();e.mu.Unlock();return err
 }
 e.mu.Unlock()
 return e.processPolled()
}
