package sdk
import (
 "context"
 "errors"
 "testing"

 "github.com/actions/scaleset"
 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

type admissionSession struct{
 s scaleset.RunnerScaleSetSession
 gate *singleJobTransport
 msg *scaleset.RunnerScaleSetMessage
 polls,acquires int
 change,failAcquire bool
}
func(h *admissionSession)Session()scaleset.RunnerScaleSetSession{return h.s}
func(h *admissionSession)GetMessage(_ context.Context,last,capacity int)(*scaleset.RunnerScaleSetMessage,error){
 h.polls++
 if last!=0 || capacity!=1{return nil,errors.New("unexpected poll")}
 if _,err:=h.gate.RoundTrip(jobReq("GET",testQueue,""));err!=nil{return nil,err}
 if h.change{h.s.MessageQueueAccessToken="changed"}
 return h.msg,nil
}
func(h *admissionSession)AcquireJobs(_ context.Context,ids []int64)([]int64,error){
 h.acquires++
 if len(ids)!=1 || ids[0]!=42{return nil,errors.New("wrong acquisition")}
 if _,err:=h.gate.RoundTrip(jobReq("POST",testAcquire,"[42]"));err!=nil{return nil,err}
 if h.failAcquire{return nil,errors.New("synthetic ambiguous secret")}
 return ids,nil
}
func admissionEvidence()poc.JobRunRead{
 return poc.JobRunRead{RunID:99,RepoID:jobProbeRepoID,HeadRepoID:jobProbeRepoID,Attempt:1,Event:"workflow_dispatch",Branch:"main",Path:jobProbePath,HeadSHA:reviewedSHA,Status:"queued",Private:true,NonFork:true,Enabled:true,Workflow:append([]byte(nil),reviewedJobWorkflow...)}
}
func TestSingleJobAdmission(t *testing.T){
 for _,tc:=range []struct{name string;badFirst,badSecond,change,noMessage,failAcquire,noReserve bool;reads,polls,acquires int;want bool}{
  {name:"success",reads:2,polls:1,acquires:1,want:true},
  {name:"no reservation",noReserve:true},
  {name:"first provenance invalid",badFirst:true,reads:1},
  {name:"second provenance invalid",badSecond:true,reads:2,polls:1},
  {name:"session changed",change:true,reads:1,polls:1},
  {name:"no message",noMessage:true,reads:1,polls:1},
  {name:"ambiguous acquire",failAcquire:true,reads:2,polls:1,acquires:1},
 }{t.Run(tc.name,func(t *testing.T){
  g,calls:=testJobGate(t,200)
  p,_:=newSingleJobProbe(99,probeLabel)
  h:=&admissionSession{s:scaleset.RunnerScaleSetSession{SessionID:[16]byte{1},RunnerScaleSet:&scaleset.RunnerScaleSet{ID:7,Name:probeLabel,RunnerGroupID:1},MessageQueueURL:testQueue,MessageQueueAccessToken:"synthetic"},gate:g,msg:probeMessage(),change:tc.change,failAcquire:tc.failAcquire}
  if tc.noMessage{h.msg=nil}
  reads:=0
  read:=func(_ context.Context,runID int64,sha string)(poc.JobRunRead,error){
   reads++
   if runID!=99 || sha!=reviewedSHA{t.Fatal("wrong read identity")}
   e:=admissionEvidence()
   if reads==1 && tc.badFirst || reads==2 && tc.badSecond{e.Workflow=[]byte("modified")}
   return e,nil
  }
  err:=acquireSingleJob(context.Background(),p,g,h,read,reviewedSHA,!tc.noReserve)
  if (err==nil)!=tc.want || p.acquired!=tc.want || reads!=tc.reads || h.polls!=tc.polls || h.acquires!=tc.acquires || *calls!=tc.polls+tc.acquires{t.Fatal("unexpected admission")}
  if !tc.noReserve{
   if acquireSingleJob(context.Background(),p,g,h,read,reviewedSHA,true)==nil || h.acquires!=tc.acquires || reads!=tc.reads{t.Fatal("replayed admission")}
  }
 })}
}
