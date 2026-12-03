//go:build darwin

package poc

import (
 "bytes"
 "context"
 "errors"
 "os/exec"
)

// Bounded output is classified locally. Never emit raw stdout/stderr,
// paths, error strings, credential data, or use output as an authority.
// A direct child exit is not a containment observation.
type NativeVersionAttemptObservation struct{
 Started bool `json:"started"`
 Exit *NativeRunnerExitObservation `json:"exit,omitempty"`
 StdoutBytes int `json:"stdout_bytes"`
 StderrBytes int `json:"stderr_bytes"`
 OutputLimitExceeded bool `json:"output_limit_exceeded"`
 ExpectedStdout bool `json:"expected_stdout"`
 Failure string `json:"failure,omitempty"`
}

type nativeVersionOutput struct{
 data bytes.Buffer
 count int
 keep bool
 exceeded bool
}

func(b *nativeVersionOutput)Write(p []byte)(int,error){
 if len(p)>nativeRuntimeACLMax-b.count{
  b.exceeded=true
  return 0,errors.New("version output exceeds observation limit")
 }
 b.count+=len(p)
 if b.keep{return b.data.Write(p)}
 return len(p),nil
}

// Fixed classification; callers must still check the exact pinned version
// and all post-run tree/ACL guards. No retry or second execution.
func nativeVersionFailure(v NativeVersionAttemptObservation,contextFailed,waitFailed bool)string{
 if contextFailed{return "context_done"}
 if !v.Started{return "start_failed"}
 if v.OutputLimitExceeded{return "output_limit"}
 if v.Exit==nil{return "exit_unverified"}
 if v.Exit.Code<0{return "exit_unverified"}
 if v.Exit.Code!=0{return "exit_nonzero"}
 if waitFailed{return "wait_failed"}
 if !v.ExpectedStdout{return "stdout_mismatch"}
 return ""
}

func observeNativeVersionAttempt(ctx context.Context,cmd *exec.Cmd)NativeVersionAttemptObservation{
 var v NativeVersionAttemptObservation
 stdout:=nativeVersionOutput{keep:true}
 stderr:=nativeVersionOutput{}
 cmd.Stdout=&stdout
 cmd.Stderr=&stderr
 err:=cmd.Start()
 if err==nil{
  v.Started=true
  err=cmd.Wait()
  if cmd.ProcessState!=nil{
   exit:=ObserveNativeRunnerExit(cmd.ProcessState)
   v.Exit=&exit
  }
 }
 v.StdoutBytes=stdout.count
 v.StderrBytes=stderr.count
 v.OutputLimitExceeded=stdout.exceeded||stderr.exceeded
 v.ExpectedStdout=stdout.data.String()==RunnerVersion+"\n"
 v.Failure=nativeVersionFailure(v,ctx.Err()!=nil,err!=nil)
 return v
}
