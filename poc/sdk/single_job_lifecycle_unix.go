//go:build darwin || linux

package sdk

import (
 "context"
 "errors"
 "net/http"
 "os/exec"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// Internal integration boundary. All callbacks are trusted controller
// dependencies, not user-supplied commands or proof of OS authorization.
// Only synthetic fixtures provide these dependencies today. A production
// caller must separately implement protected operator approval creation,
// pinned root supervisor command, authenticated transport and REST reads.
type nativeLifecycleDependencies struct{
 admission jobAdmissionDependencies
 issue jobTokenLeaseIssuer
 approve func(context.Context,poc.NativeJobBinding)(poc.NativeLaunchApproval,error)
 command func(context.Context,poc.NativeLaunchApproval)(*exec.Cmd,error)
 events http.RoundTripper
 terminal nativeTerminalReader
}

// One entry for admission through terminal receipt. No cleanup, retry or
// exported live invocation. Approval is checked against the pre-admission
// pin and the exact acquired job, before handing any JIT bytes to a child.
// A terminal receipt is not a claim of job success or deletion eligibility.
func runSingleJobLifecycle(ctx context.Context,j *jobJournal,permit *nativeAdmissionPermit,d nativeLifecycleDependencies)error{
 deny:=errors.New("single-job lifecycle incomplete; retain reservation")
 if j==nil || permit==nil || ctx.Err()!=nil || d.approve==nil ||
  d.command==nil || d.events==nil || d.terminal==nil{return deny}
 a,err:=orchestrateSingleJobAdmission(ctx,j,d.issue,d.admission,permit)
 if err!=nil || a==nil{return deny}
 p,g,c:=a.probe,a.gate,a.credential
 success:=false
 defer func(){
  if !success{
   j.mu.Lock();defer j.mu.Unlock()
   p.quarantined=true
   if j.credential==c{c.discard();j.credential=nil}
  }
 }()
 j.mu.Lock()
 n:=j.record
 if j.failed || n.Phase!="jit_verified" || n.NativeBinding==nil ||
  !j.nativeStageReadyLocked() || j.credential!=c || j.admissionPermit!=permit{
  j.mu.Unlock();return deny
 }
 binding:=*n.NativeBinding
 pre:=permit.approval
 j.mu.Unlock()
 approval,err:=d.approve(ctx,binding)
 if err!=nil || ctx.Err()!=nil ||
  !approval.Matches(binding,pre.SupervisorSHA,pre.RunnerUID,pre.RunnerGID,time.Now()){
  return deny
 }
 cmd,err:=d.command(ctx,approval)
 if err!=nil || !unusedSupervisorCommand(cmd) || ctx.Err()!=nil ||
  !approval.Matches(binding,pre.SupervisorSHA,pre.RunnerUID,pre.RunnerGID,time.Now()){
  return deny
 }
 // Attach the exact original session to a single event transport before
 // Start. Never accept an already attached or foreign event phase.
 state,err:=newJobEventState(p)
 if err!=nil{return deny}
 e,err:=newJobEventTransport(d.events,g,state)
 if err!=nil{return deny}
 j.mu.Lock()
 g.mu.Lock()
 ok:=!j.failed && j.record.Phase=="jit_verified" && j.credential==c &&
  j.sessionGate==g && j.session!=nil && g.matchesSession(j.session.Session()) &&
  g.acquisitionConfirmedLocked(p) && g.eventPhase==nil &&
  j.nativeStageReadyLocked() && ctx.Err()==nil &&
  approval.Matches(binding,pre.SupervisorSHA,pre.RunnerUID,pre.RunnerGID,time.Now())
 if ok{g.eventPhase=e}
 g.mu.Unlock();j.mu.Unlock()
 if !ok{return deny}
 // The child-side root approval file remains a separate mandatory gate
 // for any future production command. The fixture command is not that gate.
 launchCtx,cancel:=context.WithDeadline(ctx,time.Unix(approval.ExpiresUnix,0))
 h,err:=launchOwnedNativeSupervisor(launchCtx,j,p,g,binding.Commit,c,cmd,true)
 cancel()
 if err!=nil || h==nil{return deny}
 // The launch approval is a deadline to hand off, not a job lifetime
 // limit. The coordinator owns natural Wait; no kill on context expiry.
 if runConcurrentNativeEvents(ctx,j,h,e,binding.Commit)!=nil ||
  j.recordNativeTerminal(ctx,e,h,binding.Commit,d.terminal)!=nil{return deny}
 success=true
 return nil
}
