package sdk

import (
 "context"
 "errors"
 "testing"
 "time"

 "github.com/actions/scaleset"
)
const probeLabel="ci-fleet-p00-job-0123456789abcdef01234567"
const probeRunner="fleet-p00-jit-0123456789abcdef01234567"
func probeJob()scaleset.JobMessageBase{
 return scaleset.JobMessageBase{RunnerRequestID:42,JobID:"test-job",WorkflowRunID:99,OwnerName:jobProbeOwner,RepositoryName:jobProbeRepo,EventName:"workflow_dispatch",JobWorkflowRef:jobProbeWorkflow,RequestLabels:[]string{probeLabel}}
}
func probeMessage()*scaleset.RunnerScaleSetMessage{
 return &scaleset.RunnerScaleSetMessage{MessageID:1,Statistics:&scaleset.RunnerScaleSetStatistic{TotalAvailableJobs:1},JobAvailableMessages:[]*scaleset.JobAvailable{{JobMessageBase:eventBase(scaleset.MessageTypeJobAvailable)}}}
}
func TestSingleJobAcquisition(t *testing.T){
 for _,tc:=range []struct{name string;change func(*scaleset.RunnerScaleSetMessage);reserved bool;result []int64;err error;calls int;want bool}{
  {name:"success",reserved:true,result:[]int64{42},calls:1,want:true},
  {name:"no reservation",reserved:false},
  {name:"wrong run",reserved:true,change:func(m *scaleset.RunnerScaleSetMessage){m.JobAvailableMessages[0].WorkflowRunID=100}},
  {name:"wrong workflow",reserved:true,change:func(m *scaleset.RunnerScaleSetMessage){m.JobAvailableMessages[0].JobWorkflowRef="other"}},
  {name:"wrong label",reserved:true,change:func(m *scaleset.RunnerScaleSetMessage){m.JobAvailableMessages[0].RequestLabels=[]string{"other"}}},
  {name:"pull request",reserved:true,change:func(m *scaleset.RunnerScaleSetMessage){m.JobAvailableMessages[0].EventName="pull_request"}},
  {name:"wrong repository",reserved:true,change:func(m *scaleset.RunnerScaleSetMessage){m.JobAvailableMessages[0].RepositoryName="other"}},
  {name:"multiple jobs",reserved:true,change:func(m *scaleset.RunnerScaleSetMessage){m.JobAvailableMessages=append(m.JobAvailableMessages,m.JobAvailableMessages[0])}},
  {name:"missing stats",reserved:true,change:func(m *scaleset.RunnerScaleSetMessage){m.Statistics=nil}},
  {name:"busy runner",reserved:true,change:func(m *scaleset.RunnerScaleSetMessage){m.Statistics.TotalBusyRunners=1}},
  {name:"ambiguous",reserved:true,err:errors.New("secret"),calls:1},
  {name:"unexpected ID",reserved:true,result:[]int64{43},calls:1},
  {name:"no accepted job",reserved:true,calls:1},
 }{t.Run(tc.name,func(t *testing.T){
  p,err:=newSingleJobProbe(99,probeLabel);if err!=nil{t.Fatal(err)}
  m:=probeMessage();if tc.change!=nil{tc.change(m)}
  f:=&fakeAcquire{result:tc.result,err:tc.err}
  err=p.acquire(context.Background(),f,tc.reserved,m)
  if (err==nil)!=tc.want || p.acquired!=tc.want || len(f.calls)!=tc.calls{t.Fatal("unexpected acquisition")}
  if p.acquire(context.Background(),f,true,probeMessage())==nil || len(f.calls)!=tc.calls{t.Fatal("replay permitted")}
 })}
}
func TestSingleJobCleanupGate(t *testing.T){
 now:=time.Now();busy:=false
 for _,tc:=range []struct{name string;change func(*jobCleanupObservation);skipStart,skipComplete,wrongRunner bool;want bool}{
  {name:"terminal exit offline",want:true},
  {name:"before start",skipStart:true,skipComplete:true},
  {name:"while running",skipComplete:true},
  {name:"wrong runner event",wrongRunner:true},
  {name:"busy",change:func(o *jobCleanupObservation){b:=true;o.busy=&b}},
  {name:"unknown busy",change:func(o *jobCleanupObservation){o.busy=nil}},
  {name:"online",change:func(o *jobCleanupObservation){o.status="online"}},
  {name:"stale",change:func(o *jobCleanupObservation){o.observedAt=now.Add(-31*time.Second)}},
  {name:"unfenced",change:func(o *jobCleanupObservation){o.launchFenced=false}},
  {name:"not exited",change:func(o *jobCleanupObservation){o.processExited=false}},
  {name:"REST terminal missing",change:func(o *jobCleanupObservation){o.restTerminalVerified=false}},
  {name:"remaining job",change:func(o *jobCleanupObservation){o.stats.TotalAssignedJobs=1}},
  {name:"missing statistics",change:func(o *jobCleanupObservation){o.stats=nil}},
 }{t.Run(tc.name,func(t *testing.T){
  p,_:=newSingleJobProbe(99,probeLabel)
  if p.acquire(context.Background(),&fakeAcquire{result:[]int64{42}},true,probeMessage())!=nil || p.bindRunner(5,probeRunner)!=nil{t.Fatal("setup")}
  if !tc.skipStart{
   id:=5;if tc.wrongRunner{id=6}
   err:=p.observeStarted(&scaleset.JobStarted{RunnerID:id,RunnerName:probeRunner,JobMessageBase:probeJob()})
   if (err!=nil)!=tc.wrongRunner{t.Fatal("start gate")}
  }
  if !tc.skipComplete && !tc.wrongRunner{if p.observeCompleted(&scaleset.JobCompleted{RunnerID:5,RunnerName:probeRunner,JobMessageBase:probeJob(),Result:"test-terminal"})!=nil{t.Fatal("completion gate")}}
  o:=jobCleanupObservation{runnerID:5,runnerName:probeRunner,status:"offline",busy:&busy,observedAt:now,stats:&scaleset.RunnerScaleSetStatistic{},processExited:true,launchFenced:true,restTerminalVerified:true}
  if tc.change!=nil{tc.change(&o)}
  if p.cleanupCandidate(o,now)!=tc.want{t.Fatal("unsafe cleanup decision")}
 })}
}
