package poc

import (
 "errors"
 "os/exec"
)

// JobProcessEvidence reports only a direct child's natural exit. It is not
// proof of terminal job state, descendant fencing or cleanup authorization.
type JobProcessEvidence struct{
 Started bool `json:"started"`
 Exited bool `json:"exited"`
 ExitZero bool `json:"exit_zero"`
}

// WaitJobProcess is deliberately distinct from the idle STOP protocol.
// The caller supplies a trusted, already started command with no cancellation
// hook. Manager EOF, job status errors, and idle timeouts must never signal it.
// This primitive has no timeout or kill path. A future supervisor must handle
// monitoring/disconnection independently and persist ownership before launch.
func WaitJobProcess(cmd *exec.Cmd)(JobProcessEvidence,error){
 var e JobProcessEvidence
 if cmd==nil || cmd.Process==nil || cmd.ProcessState!=nil || cmd.Cancel!=nil{return e,errors.New("invalid started job process")}
 e.Started=true
 err:=cmd.Wait()
 if cmd.ProcessState==nil || !cmd.ProcessState.Exited(){return e,errors.New("job process exit not verified")}
 e.Exited=true
 e.ExitZero=err==nil && cmd.ProcessState.ExitCode()==0
 if !e.ExitZero{return e,errors.New("job process did not exit zero; retain resources")}
 return e,nil
}
