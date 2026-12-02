//go:build darwin || linux

package sdk

import (
 "context"
 "errors"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// Callers hold e.mu then j.mu, matching the event receipt lock order.
// Direct child/supervisor exit evidence is not descendant containment.
func(j *jobJournal)nativeTerminalReadyLocked(e *jobEventTransport,h *ownedNativeSupervisor,sha string)bool{
 if !j.nativeEventReadyLocked(e,h,sha){return false}
 n:=j.record
 return n.Phase=="native_report_observed" && n.NativeReportObserved &&
  n.NativeExitZero!=nil && h.cmd!=nil && h.cmd.ProcessState!=nil &&
  h.cmd.ProcessState.Exited() && h.cmd.ProcessState.Success()==*n.NativeExitZero &&
  j.credential==nil && j.nativeEvents==e && n.Assigned && n.Started && n.Completed &&
  e.state.assigned && e.state.p.started && e.state.p.completed &&
  !e.state.quarantined && !e.state.p.quarantined &&
  n.NativeEventAckPending==0 && n.NativeEventAckCursor>n.MessageID &&
  n.NativeEventAckCursor==e.state.cursor && e.state.pending==0 &&
  e.ackID==0 && !e.ackSent && !e.ackOK && e.pendingWire==nil
}

// The trusted dependency must obtain a fresh read-only REST observation
// for the exact probe. Tests substitute a synthetic reader. No live caller,
// token exchange, queue ACK, resource deletion or process control here.
type nativeTerminalReader func(context.Context,*singleJobProbe,string)(poc.JobTerminalRead,error)

// Serialize the terminal observation with the completed event state. A
// failed read is not a mutation and does not discard the confirmed receipt.
// The only persisted REST fields are a numeric job ID, known conclusion
// and observation time. REST job ID is NOT the SDK request ID.
func(j *jobJournal)recordNativeTerminal(ctx context.Context,e *jobEventTransport,h *ownedNativeSupervisor,sha string,read nativeTerminalReader)error{
 deny:=errors.New("native terminal observation not verified; retain reservation")
 if j==nil || e==nil || read==nil || ctx.Err()!=nil{return deny}
 e.mu.Lock();defer e.mu.Unlock()
 j.mu.Lock()
 if !j.nativeTerminalReadyLocked(e,h,sha) || j.record.NativeRESTJobID!=0 ||
  j.record.NativeRESTConclusion!="" || j.record.NativeRESTObservedUnixNano!=0{
  j.mu.Unlock();return deny
 }
 p:=e.state.p
 j.mu.Unlock()
 observed,err:=read(ctx,p,sha)
 j.mu.Lock();defer j.mu.Unlock()
 if err!=nil || ctx.Err()!=nil || !j.nativeTerminalReadyLocked(e,h,sha) ||
  !terminalMatches(p,sha,observed,time.Now()) || j.record.NativeRESTJobID!=0{return deny}
 n:=j.record
 n.NativeRESTJobID=observed.RESTJobID
 n.NativeRESTConclusion=observed.Conclusion
 n.NativeRESTObservedUnixNano=observed.ObservedAt.UnixNano()
 if j.write(n)!=nil{return deny}
 return nil
}

// Conservative OFFLINE review gate, not a deletion authorization. The
// remote observation must be independently authenticated by a future
// adapter; owner identity is the expected session owner, not a claim that
// the existing REST API currently exposes that ownership field.
// Re-read terminal and runner observations immediately before any future
// human-approved cleanup. No remote read or write is performed here.
// A native ReviewCandidate is deliberately withheld until independent
// containment evidence exists. Direct exit and even an absent PGID cannot
// establish that an escaped descendant is gone. Quarantine here is a
// decision to retain resources, not a journal mutation or a kill request.
func(j *jobJournal)reviewNativeCleanup(ctx context.Context,e *jobEventTransport,h *ownedNativeSupervisor,sha string,observed poc.CleanupObservation,now time.Time)poc.CleanupDecision{
 if j==nil || e==nil || ctx.Err()!=nil || now.IsZero(){return poc.Quarantine}
 e.mu.Lock();defer e.mu.Unlock()
 j.mu.Lock();defer j.mu.Unlock()
 n:=j.record
 if !j.nativeTerminalReadyLocked(e,h,sha) || n.NativeRESTJobID<=0 || n.NativeRESTObservedUnixNano<=0{return poc.Quarantine}
 switch n.NativeRESTConclusion{case "success","failure","cancelled","timed_out":default:return poc.Quarantine}
 terminalAt:=time.Unix(0,n.NativeRESTObservedUnixNano)
 if terminalAt.After(now) || now.Sub(terminalAt)>30*time.Second{return poc.Quarantine}
 // Do not equate a successful job with a zero supervisor exit or vice
 // versa. A nonzero natural exit is terminal evidence, not job success.
 decision:=poc.ReviewCleanup(poc.CleanupRecord{
  RepoID:n.RepositoryID,RunnerID:int64(n.RunnerID),ScaleSetID:n.SetID,
  RunnerName:e.state.p.runnerName,OwnerID:j.sessionGate.owner,
  LaunchFenced:j.credential==nil && h.claimed,ProcessExited:true,TerminalObserved:true,
 },observed,now)
 return nativeCleanupWithoutContainment(decision)
}

// No production containment provider exists yet. Do not introduce a caller-
// supplied boolean that could turn a direct Wait or group query into proof.
// Preserve active-resource Retain; all other outcomes fail closed.
func nativeCleanupWithoutContainment(decision poc.CleanupDecision)poc.CleanupDecision{
 if decision==poc.Retain{return poc.Retain}
 return poc.Quarantine
}
