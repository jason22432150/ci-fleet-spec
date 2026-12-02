//go:build darwin || linux

package sdk

import (
 "context"
 "errors"
 "io"
 "os"
 "os/exec"
 "syscall"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// Exact process/pipe pair created by the controller. No exported constructor,
// arbitrary PID attachment, reopening, or replay. Access under journal.mu.
type ownedNativeSupervisor struct{
 journal *jobJournal
 cmd *exec.Cmd
 report *os.File
 pid int
 claimed bool
}

func unusedSupervisorCommand(cmd *exec.Cmd)bool{
 return cmd!=nil && cmd.Process==nil && cmd.ProcessState==nil &&
  cmd.Cancel==nil && cmd.WaitDelay==0 && cmd.SysProcAttr==nil &&
  cmd.Stdin==nil && cmd.Stdout==nil && cmd.Stderr==nil &&
  len(cmd.ExtraFiles)==0 && cmd.Env!=nil && cmd.Path!=""
}

// The trusted command factory remains a controller dependency. This internal
// adapter has no live command factory, privilege transition or CLI; its
// subprocess tests use only a fixed test binary. It does not authenticate
// executable provenance or prove UID isolation. Never supply user commands.
// Returns the exact owned handle only after durable credential delivery.
// Once Start succeeds, failed handoff always closes the pipe and naturally
// reaps the process, even if that wait outlasts the caller context.
func launchOwnedNativeSupervisor(ctx context.Context,j *jobJournal,p *singleJobProbe,g *singleJobTransport,sha string,c *jobJITCredential,cmd *exec.Cmd,approved bool)(*ownedNativeSupervisor,error){
 deny:=errors.New("native supervisor launch not verified; retain reservation")
 if j==nil || !approved || ctx.Err()!=nil || !unusedSupervisorCommand(cmd){return nil,deny}
 var h *ownedNativeSupervisor
 err:=handoffSingleJobJournaled(ctx,j,p,g,sha,c,func(bounded context.Context,frame io.Reader)error{
  // handoffSingleJobJournaled holds j.mu and has already synced launch_intent.
  if bounded.Err()!=nil || j.failed || j.record.Phase!="launch_intent" ||
   j.record.NativeBinding==nil || !j.record.NativeArchiveVerified || j.nativeStage==nil ||
   j.nativeStage.binding!=*j.record.NativeBinding || j.nativeSupervisor!=nil ||
   !unusedSupervisorCommand(cmd) || !j.rootNativeCommandReadyLocked(cmd){return deny}
  input,send,err:=os.Pipe()
  if err!=nil{return deny}
  defer input.Close();defer send.Close()
  report,output,err:=os.Pipe()
  if err!=nil{return deny}
  defer output.Close()
  keep:=false
  defer func(){if !keep{_ = report.Close()}}()
  deadline,ok:=bounded.Deadline()
  if !ok || send.SetWriteDeadline(deadline)!=nil{return deny}
  cmd.Stdin=input;cmd.ExtraFiles=[]*os.File{output}
  cmd.SysProcAttr=&syscall.SysProcAttr{Setsid:true}
  if cmd.Start()!=nil{return deny}
  h=&ownedNativeSupervisor{journal:j,cmd:cmd,report:report,pid:cmd.Process.Pid}
  j.nativeSupervisor=h;keep=true
  // Parent must not keep the read side of input or write side of report.
  _=input.Close();_=output.Close()
  n,writeErr:=io.Copy(send,frame)
  closeErr:=send.Close()
  if writeErr!=nil || closeErr!=nil || n<2 || n>jobJITMax+1 || bounded.Err()!=nil{return deny}
  return nil
 },approved)
 if err!=nil || h==nil{
  if h!=nil{
   j.mu.Lock();h.claimed=true;j.mu.Unlock()
   _=h.report.Close()
   _,_=poc.WaitJobProcess(h.cmd)
  }
  return nil,deny
 }
 return h,nil
}
