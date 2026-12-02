//go:build darwin

package main

import (
 "errors"
 "os"
 "syscall"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// Internal invocation boundary, deliberately NOT reachable from run().
// Validate protected root approval before any credential read; inherited
// pipe deadlines must be supported or fail closed. Real host behavior
// has not been verified. FD3 is never inherited by Runner.
func runApprovedNativeInvocation(exe string,args []string,input,report *os.File)error{
 deny:=errors.New("approved native invocation denied; retain evidence")
 if !isolatedSupervisorHost(exe) || syscall.Getpgrp()!=os.Getpid() ||
  input==nil || report==nil || input.Fd()!=0 || report.Fd()!=3{return deny}
 b,err:=poc.ParseNativeSupervisorLaunchArgs(args);if err!=nil{return deny}
 in,err:=input.Stat();if err!=nil || in.Mode()&os.ModeNamedPipe==0{return deny}
 out,err:=report.Stat();if err!=nil || out.Mode()&os.ModeNamedPipe==0{return deny}
 syscall.CloseOnExec(3)
 defer report.Close();defer input.Close()
 digest,err:=isolatedSupervisorDigest(exe);if err!=nil{return deny}
 i,err:=lookupIsolatedRunner();if err!=nil{return deny}
 a,err:=readNativeLaunchApproval(poc.NativeSupervisorEvidenceRoot,b)
 if err!=nil || !a.Matches(b,digest,i.uid,i.gid,time.Now()){return deny}
 expiry:=time.Unix(a.ExpiresUnix,0)
 deadline:=time.Now().Add(10*time.Second);if expiry.Before(deadline){deadline=expiry}
 if input.SetReadDeadline(deadline)!=nil{return deny}
 config,err:=readDetachedFrame(input)
 _=input.Close()
 if err!=nil || config==poc.NativeProbeValue || !time.Now().Before(expiry){return deny}
 return runIsolatedPreparedNativeJob(exe,args[1],config,b,report)
}
