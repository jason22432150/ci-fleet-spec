package sdk

import (
 "context"
 "errors"
 "regexp"
 "strings"
 "time"

 "github.com/actions/scaleset"
)

const jobProbeOwner = "jason22432150"
const jobProbeRepo = "ci-fleet-sandbox"
// Proposed workflow path; this contract does not enable or dispatch it.
// The caller must separately verify the reviewed immutable commit and run.
const jobProbeWorkflow = "jason22432150/ci-fleet-sandbox/.github/workflows/p00-job.yml@refs/heads/main"
var jobProbeLabel=regexp.MustCompile(`^ci-fleet-p00-job-[0-9a-f]{24}$`)

// singleJobProbe is an in-memory, single-controller state machine for one
// manually dispatched sandbox job. It has no launch/stop/delete side effects.
// The caller owns a reserved slot and must serialize all calls. Unknown
// outcomes are sticky; a restart is NOT permission to replay an acquisition.
type singleJobProbe struct {
 runID int64
 label string
 attempted,acquired,quarantined bool
 requestID int64
 admissionMessageID int
 jobID string
 runnerID int
 runnerName string
 started,completed bool
}

func newSingleJobProbe(runID int64,label string)(*singleJobProbe,error){
 if runID<=0 || !jobProbeLabel.MatchString(label){return nil,errors.New("invalid single-job scope")}
 return &singleJobProbe{runID:runID,label:label},nil
}
func(p *singleJobProbe)matches(b scaleset.JobMessageBase)bool{
 return b.RunnerRequestID>0 && strings.TrimSpace(b.JobID)!="" && b.WorkflowRunID==p.runID &&
  strings.EqualFold(b.OwnerName,jobProbeOwner) && strings.EqualFold(b.RepositoryName,jobProbeRepo) &&
  b.EventName=="workflow_dispatch" && b.JobWorkflowRef==jobProbeWorkflow &&
  len(b.RequestLabels)==1 && b.RequestLabels[0]==p.label
}
func(p *singleJobProbe)fail()error{
 p.quarantined=true
 return errors.New("single-job evidence unknown or mismatched; retain resources")
}

// Exactly one available event is accepted. The caller must have already
// reserved the one native slot and verified the reviewed workflow commit.
// Never acknowledge/retry an ambiguous response or accept a different ID.
func(p *singleJobProbe)acquire(ctx context.Context,c acquirer,reserved bool,m *scaleset.RunnerScaleSetMessage)error{
 if p.quarantined || p.attempted{return errors.New("single-job acquisition already attempted or quarantined")}
 if !reserved || m==nil || m.Statistics==nil || len(m.JobAvailableMessages)!=1 ||
  len(m.JobAssignedMessages)!=0 || len(m.JobStartedMessages)!=0 || len(m.JobCompletedMessages)!=0{return p.fail()}
 s:=m.Statistics
 if s.TotalAvailableJobs!=1 || s.TotalAcquiredJobs!=0 || s.TotalAssignedJobs!=0 || s.TotalRunningJobs!=0 ||
  s.TotalRegisteredRunners!=0 || s.TotalBusyRunners!=0 || s.TotalIdleRunners!=0{return p.fail()}
 job:=m.JobAvailableMessages[0]
 if job==nil || !p.matches(job.JobMessageBase){return p.fail()}
 p.requestID=job.RunnerRequestID
 p.admissionMessageID=m.MessageID
 p.jobID=job.JobID
 p.attempted=true
 got,err:=c.AcquireJobs(ctx,[]int64{p.requestID})
 if err!=nil || len(got)!=1 || got[0]!=p.requestID{return p.fail()}
 p.acquired=true
 return nil
}
func(p *singleJobProbe)bindRunner(id int,name string)error{
 if p.quarantined || !p.acquired || p.runnerID!=0 || id<=0 || name!="fleet-p00-jit-"+strings.TrimPrefix(p.label,"ci-fleet-p00-job-"){return p.fail()}
 p.runnerID=id
 p.runnerName=name
 return nil
}
func(p *singleJobProbe)matchesBound(b scaleset.JobMessageBase,id int,name string)bool{
 return p.acquired && p.runnerID>0 && p.matches(b) && b.RunnerRequestID==p.requestID &&
  b.JobID==p.jobID && id==p.runnerID && name==p.runnerName
}
func(p *singleJobProbe)observeStarted(j *scaleset.JobStarted)error{
 if p.quarantined || p.completed || j==nil || !p.matchesBound(j.JobMessageBase,j.RunnerID,j.RunnerName){return p.fail()}
 p.started=true // identical repeat is idempotent
 return nil
}
func(p *singleJobProbe)observeCompleted(j *scaleset.JobCompleted)error{
 if p.quarantined || !p.started || j==nil || !p.matchesBound(j.JobMessageBase,j.RunnerID,j.RunnerName){return p.fail()}
 // SDK Result is an opaque string. Require nonempty bounded value only.
 // A completion event does NOT certify success or replace REST run evidence.
 if strings.TrimSpace(j.Result)=="" || len(j.Result)>128{return p.fail()}
 p.completed=true
 return nil
}
type jobCleanupObservation struct{
 runnerID int
 runnerName,status string
 busy *bool
 observedAt time.Time
 stats *scaleset.RunnerScaleSetStatistic
 processExited,launchFenced,restTerminalVerified bool
}
// A candidate is only for fresh independent review, never permission to
// terminate a busy job or delete a runner. Idle timeouts must not call this.
func(p *singleJobProbe)cleanupCandidate(o jobCleanupObservation,now time.Time)bool{
 if p.quarantined || !p.completed || !p.started || !o.restTerminalVerified || !o.processExited || !o.launchFenced ||
  o.runnerID!=p.runnerID || o.runnerName!=p.runnerName || o.status!="offline" || o.busy==nil || *o.busy ||
  o.observedAt.IsZero() || o.observedAt.After(now) || now.Sub(o.observedAt)>30*time.Second || o.stats==nil{return false}
 s:=o.stats
 return s.TotalAvailableJobs==0 && s.TotalAcquiredJobs==0 && s.TotalAssignedJobs==0 && s.TotalRunningJobs==0 &&
  s.TotalBusyRunners==0 && s.TotalRegisteredRunners>=0 && s.TotalRegisteredRunners<=1 &&
  s.TotalIdleRunners>=0 && s.TotalIdleRunners<=s.TotalRegisteredRunners
}
