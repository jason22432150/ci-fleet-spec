package sdk

import (
 "bytes"
 "context"
 "errors"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// Separate REST job conclusion from the SDK's opaque event result.
// No authorization to stop a process, ACK or remove remote resources.
func observeJobTerminal(ctx context.Context,p *singleJobProbe,token,sha string)(poc.JobTerminalRead,error){
 if p==nil || p.quarantined || !p.acquired || !p.started || !p.completed || p.runnerID<=0 || !jobSHA.MatchString(sha){
  return poc.JobTerminalRead{},errors.New("terminal observation prerequisites missing")
 }
 e,err:=poc.ReadSandboxJobTerminal(ctx,token,p.runID,sha,p.label,p.runnerID)
 if err!=nil || !terminalMatches(p,sha,e,time.Now()){return poc.JobTerminalRead{},errors.New("terminal evidence unknown; retain resources")}
 return e,nil
}
func terminalMatches(p *singleJobProbe,sha string,e poc.JobTerminalRead,now time.Time)bool{
 r:=e.Run
 if p==nil || p.quarantined || !p.acquired || !p.started || !p.completed || p.runnerID<=0 ||
  !jobSHA.MatchString(sha) || e.RESTJobID<=0 || e.RunnerID!=p.runnerID || e.RunnerName!=p.runnerName || e.Label!=p.label ||
  r.RunID!=p.runID || r.RepoID!=jobProbeRepoID || r.HeadRepoID!=jobProbeRepoID || r.Attempt!=1 ||
  r.Event!="workflow_dispatch" || r.Branch!="main" || r.Path!=jobProbePath || r.HeadSHA!=sha ||
  !r.Private || !r.NonFork || !r.Enabled || r.Status!="completed" || r.Conclusion!=e.Conclusion ||
  !bytes.Equal(r.Workflow,reviewedJobWorkflow) || e.ObservedAt.IsZero() || e.ObservedAt.After(now) || now.Sub(e.ObservedAt)>30*time.Second{return false}
 switch e.Conclusion{case "success","failure","cancelled","timed_out":return true}
 return false
}
