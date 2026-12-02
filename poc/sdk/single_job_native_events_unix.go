//go:build darwin || linux

package sdk

import (
 "context"
 "errors"
)

// Independent journal event cursor. Never replace the native report phase
// or admission message ID. These boundaries are exercised with isolated
// synthetic event transport only; no live session attachment is provided.
// The existing API checkpoint remains closed until trusted supervisor UID
// isolation and live event sequencing have been established.
func(j *jobJournal)nativeEventReadyLocked(e *jobEventTransport,h *ownedNativeSupervisor,sha string)bool{
 n:=j.record
 if e==nil || e.state==nil || e.state.p==nil || h==nil || h!=j.nativeSupervisor ||
  h.journal!=j || !h.claimed || h.pid<=1 || j.failed ||
  !n.APICreation || !n.TokenBundleVerified || !n.SetAPIVerified ||
  !n.SessionRequired || !n.SessionAPIVerified || !n.DispatchAPIVerified ||
  !n.JITAPIVerified || !n.HandoffDelivered || !n.NativeArchiveVerified ||
  (n.Phase!="native_report_started" && n.Phase!="native_report_observed") ||
  n.NativeSupervisorPID!=h.pid || n.NativeChildPID<=1 || n.NativeBinding==nil ||
  j.nativeStage==nil || j.nativeStage.binding!=*n.NativeBinding ||
  e.session==nil || e.session!=j.sessionGate || j.session==nil ||
  (j.nativeEvents!=nil && j.nativeEvents!=e){return false}
 p:=e.state.p
 return j.identity(p,e.session,sha) && e.session.acquisitionConfirmed(p) &&
  e.session.matchesSession(j.session.Session()) &&
  n.RunnerID==p.runnerID && n.RunnerID==n.NativeBinding.RunnerID &&
  n.RequestID==p.requestID && n.MessageID==p.admissionMessageID
}

// Called synchronously by the isolated event transport's ACK saver while
// e.mu is held. Durable intent is required before DELETE. If the receipt
// is ambiguous, the pending ID is retained and cannot be replayed.
func(j *jobJournal)nativeEventSaver(e *jobEventTransport,h *ownedNativeSupervisor,sha string)saveJobCheckpoint{
 return func(ctx context.Context,cp jobEventCheckpoint)error{
  deny:=errors.New("native event checkpoint denied")
  j.mu.Lock();defer j.mu.Unlock()
  n:=j.record
  if ctx.Err()!=nil || !j.nativeEventReadyLocked(e,h,sha) ||
   e.state.quarantined || e.state.p.quarantined ||
   cp!=e.state.checkpoint() || cp.RunID!=n.RunID || cp.RequestID!=n.RequestID ||
   cp.MessageID<=0 || n.NativeEventAckPending!=0 ||
   n.NativeEventAckCursor!=e.state.cursor || n.Completed ||
   (n.Assigned && !cp.Assigned) || (n.Started && !cp.Started) ||
   (cp.Started && !cp.Assigned) || (cp.Completed && !cp.Started){return deny}
  if n.NativeEventAckCursor==0{
   if cp.MessageID!=n.MessageID || cp.Assigned || cp.Started || cp.Completed{return deny}
  }else if cp.MessageID<=n.NativeEventAckCursor{return deny}
  n.NativeEventAckPending=cp.MessageID
  n.Assigned=cp.Assigned;n.Started=cp.Started;n.Completed=cp.Completed
  if j.write(n)!=nil{return deny}
  j.nativeEvents=e
  return nil
 }
}

// After the exact SDK event transport has verified DELETE and advanced
// its in-memory cursor, persist a separate receipt. No further poll or
// ACK is allowed by the orchestrator until this returns successfully.
// No live caller currently attaches this adapter to the SDK session.
func(j *jobJournal)confirmNativeEventAck(ctx context.Context,e *jobEventTransport,h *ownedNativeSupervisor,sha string)error{
 deny:=errors.New("native event receipt denied; retain reservation")
 if e==nil{return deny}
 e.mu.Lock();defer e.mu.Unlock()
 j.mu.Lock();defer j.mu.Unlock()
 n:=j.record
 if ctx.Err()!=nil || !j.nativeEventReadyLocked(e,h,sha) || j.nativeEvents!=e ||
  n.NativeEventAckPending<=0 || n.NativeEventAckPending<=n.NativeEventAckCursor ||
  e.state.quarantined || e.state.pending!=0 || e.state.cursor!=n.NativeEventAckPending ||
  e.ackID!=0 || e.ackSent || e.ackOK ||
  n.Assigned!=e.state.assigned || n.Started!=e.state.p.started || n.Completed!=e.state.p.completed{return deny}
 n.NativeEventAckCursor=n.NativeEventAckPending;n.NativeEventAckPending=0
 if j.write(n)!=nil{_ = e.state.fail();return deny}
 return nil
}
