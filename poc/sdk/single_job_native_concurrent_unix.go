//go:build darwin || linux

package sdk

import (
 "context"
 "errors"
)

// Internal concurrent lifecycle coordinator. Requires the exact session
// and event transport already attached by a trusted caller. Only synthetic
// tests currently attach that transport; no live CLI, launch, issuance,
// attachment or cleanup is exposed here. One serialized event consumer;
// the report collector alone owns Wait. No context-triggered process kill.
func runConcurrentNativeEvents(ctx context.Context,j *jobJournal,h *ownedNativeSupervisor,e *jobEventTransport,sha string)error{
 deny:=errors.New("native concurrent lifecycle incomplete; retain reservation")
 if j==nil || h==nil || e==nil || e.state==nil || e.state.p==nil || e.session==nil{return deny}
 // Before starting the collector, check the exact ownership pair. This
 // caller is single-owner; no other collector or event consumer may run.
 e.mu.Lock();j.mu.Lock()
 g:=e.session
 g.mu.Lock();attached:=g.eventPhase==e;g.mu.Unlock()
 ok:=attached && h==j.nativeSupervisor && h.journal==j && !h.claimed &&
  !j.failed && j.record.Phase=="handoff_delivered" && j.record.HandoffDelivered &&
  j.sessionGate==g && j.session!=nil && g.matchesSession(j.session.Session()) &&
  j.identity(e.state.p,g,sha) && g.acquisitionConfirmed(e.state.p) &&
  j.nativeEvents==nil && j.record.NativeEventAckPending==0 && j.record.NativeEventAckCursor==0 &&
  e.state.cursor==0 && e.state.pending==e.state.p.admissionMessageID &&
  !e.state.quarantined && !e.state.p.quarantined
 session:=j.session
 j.mu.Unlock();e.mu.Unlock()
 if !ok{return deny}
 bounded,cancel:=context.WithCancel(ctx);defer cancel()
 started:=make(chan struct{})
 done:=make(chan error,1)
 go func(){
  err:=collectNativeJobReportWithStart(bounded,j,h,started)
  if err!=nil{cancel()}
  done<-err
 }()
 // If a report fails before Start is verified, never poll or ACK.
 select{
 case <-started:
 case <-done:
  e.mu.Lock();_ = e.state.fail();e.mu.Unlock()
  return deny
 case <-bounded.Done():
  <-done
  e.mu.Lock();_ = e.state.fail();e.mu.Unlock()
  return deny
 }
 // Each confirmed ACK must be durably receipted before the next GET.
 // Report failure cancels requests; event failure closes the report pipe
 // and still waits for the supervisor to exit naturally.
 loopErr:=func()error{
  for {
   if bounded.Err()!=nil{return deny}
   if e.ack(bounded,session,j.nativeEventSaver(e,h,sha))!=nil ||
    j.confirmNativeEventAck(bounded,e,h,sha)!=nil{return deny}
   if e.state.p.completed{return nil}
   msg,err:=session.GetMessage(bounded,e.state.cursor,1)
   if err!=nil || msg==nil || e.processPolled()!=nil{return deny}
  }
 }()
 if loopErr!=nil{cancel()}
 reportErr:=<-done
 if loopErr!=nil || reportErr!=nil || ctx.Err()!=nil{
  e.mu.Lock();_ = e.state.fail();e.mu.Unlock()
  return deny
 }
 e.mu.Lock();defer e.mu.Unlock()
 j.mu.Lock();defer j.mu.Unlock()
 if !j.nativeTerminalReadyLocked(e,h,sha){_ = e.state.fail();return deny}
 return nil
}
