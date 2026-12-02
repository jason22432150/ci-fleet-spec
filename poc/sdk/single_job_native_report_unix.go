//go:build darwin || linux

package sdk

import (
 "context"
 "errors"
 "os"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// Internal collection of the exact process and report pipe previously
// created by the owned launcher. No arbitrary PID lookup or disk fallback.
// The controller must start collection concurrently with job observation
// in a future live path; this complete-report gate alone cannot enable ACK.
// Once accepted, this function owns the pipe and natural Wait, even on
// invalid reports or cancellation. Cancellation closes only the pipe.
func collectNativeJobReport(ctx context.Context,j *jobJournal,h *ownedNativeSupervisor)error{
 return collectNativeJobReportWithStart(ctx,j,h,nil)
}

// Notify only after the start record is durable. Notification is a fixed
// channel close, not an arbitrary callback under the journal lock.
func collectNativeJobReportWithStart(ctx context.Context,j *jobJournal,h *ownedNativeSupervisor,started chan<- struct{})error{
 deny:=errors.New("native supervisor report unverified; retain reservation")
 if j==nil || h==nil{return deny}
 j.mu.Lock()
 if h!=j.nativeSupervisor || h.journal!=j || h.claimed{j.mu.Unlock();return deny}
 h.claimed=true
 cmd,report:=h.cmd,h.report
 if cmd==nil || report==nil || cmd.Process==nil || cmd.ProcessState!=nil || cmd.Cancel!=nil ||
  cmd.Process.Pid<=1 || cmd.Process.Pid!=h.pid{j.mu.Unlock();return deny}
 // From this point the single collector owns Wait, including early failures.
 defer func(){_ = report.Close();if cmd.ProcessState==nil{_,_=poc.WaitJobProcess(cmd)}}()
 info,err:=report.Stat()
 n:=j.record
 if err!=nil || info.Mode()&os.ModeNamedPipe==0 || ctx.Err()!=nil || j.failed ||
  n.Phase!="handoff_delivered" || !n.HandoffDelivered || !n.NativeArchiveVerified ||
  n.NativeBinding==nil || j.nativeStage==nil || j.nativeStage.binding!=*n.NativeBinding ||
  n.NativeReportObserved || n.NativeSupervisorPID!=0{
  j.mu.Unlock();return deny
 }
 binding:=*n.NativeBinding;pid:=h.pid
 n.Phase="native_report_intent"
 if j.write(n)!=nil{j.mu.Unlock();return deny}
 j.mu.Unlock()
 stop:=context.AfterFunc(ctx,func(){_ = report.Close()})
 defer stop()
 exit,reportErr:=poc.ReadNativeJobReportStreaming(report,binding,pid,func(start poc.NativeJobStarted)error{
  j.mu.Lock();defer j.mu.Unlock()
  n:=j.record
  if ctx.Err()!=nil || j.failed || n.Phase!="native_report_intent" || n.NativeBinding==nil || *n.NativeBinding!=binding{return deny}
  n.Phase="native_report_started";n.NativeSupervisorPID=pid;n.NativeChildPID=start.ChildPID
  if err:=j.write(n);err!=nil{return err}
  if started!=nil{close(started)}
  return nil
 })
 _=report.Close()
 // No context-kill, signals or process release. Even malformed evidence
 // must not kill an active job. Wait may outlast the caller context.
 supervisor,waitErr:=poc.WaitJobProcess(cmd)
 if reportErr!=nil || ctx.Err()!=nil || !supervisor.Started || !supervisor.Exited ||
  supervisor.ExitZero!=exit.Process.ExitZero || (waitErr==nil)!=supervisor.ExitZero{return deny}
 j.mu.Lock();defer j.mu.Unlock()
 n=j.record
 if j.failed || n.Phase!="native_report_started" || n.NativeBinding==nil || *n.NativeBinding!=binding ||
  n.NativeSupervisorPID!=pid || n.NativeChildPID!=exit.Start.ChildPID{return deny}
 n.Phase="native_report_observed";n.NativeSupervisorPID=pid;n.NativeChildPID=exit.Start.ChildPID
 zero:=exit.Process.ExitZero;n.NativeExitZero=&zero;n.NativeReportObserved=true
 return j.write(n)
}
