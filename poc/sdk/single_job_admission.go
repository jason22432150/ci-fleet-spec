package sdk

import (
 "context"
 "errors"

 "github.com/actions/scaleset"
 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

type singleJobSession interface{
 acquirer
 GetMessage(context.Context,int,int)(*scaleset.RunnerScaleSetMessage,error)
 Session() scaleset.RunnerScaleSetSession
}
var _ singleJobSession=(*scaleset.MessageSessionClient)(nil)

type jobProvenanceReader func(context.Context,int64,string)(poc.JobRunRead,error)

// The real reader uses a separately scoped Actions/Contents read token.
// Never pass the token into the native runner or the session transport.
func scopedJobReader(token string)jobProvenanceReader{
 return func(ctx context.Context,runID int64,sha string)(poc.JobRunRead,error){
  return poc.ReadSandboxJobRun(ctx,token,runID,sha)
 }
}
func checkedJobEvidence(p *singleJobProbe,sha string,r poc.JobRunRead)(jobRunEvidence,bool){
 e:=jobRunEvidence{RunID:r.RunID,RepoID:r.RepoID,HeadRepoID:r.HeadRepoID,Attempt:r.Attempt,
 Event:r.Event,Branch:r.Branch,Path:r.Path,HeadSHA:r.HeadSHA,Status:r.Status,
 Private:r.Private,NonFork:r.NonFork,Enabled:r.Enabled}
 return e,verifyJobRun(p,sha,e,r.Workflow)
}

func(t *singleJobTransport)matchesSession(s scaleset.RunnerScaleSetSession)bool{
 return s.SessionID==t.sessionID && s.OwnerName==t.owner &&
  s.RunnerScaleSet!=nil && s.RunnerScaleSet.ID==t.setID &&
  s.RunnerScaleSet.Name==t.label && s.RunnerScaleSet.RunnerGroupID==1 &&
  s.MessageQueueURL==t.queue && s.MessageQueueAccessToken==t.token
}

// One serialized admission attempt. No launch, signal, acknowledgement,
// session close or deletion. Caller must hold an exclusive reservation and
// a verified session using the supplied gate before entering. Until a
// job-capable supervisor is integrated this must not be invoked live.
// Any failure after polling quarantines the attempt, never retries it.
func acquireSingleJob(ctx context.Context,p *singleJobProbe,g *singleJobTransport,h singleJobSession,read jobProvenanceReader,sha string,reserved bool)error{
 return acquireSingleJobWithHooks(ctx,p,g,h,read,sha,reserved,nil,nil)
}

// Offline tests use the unjournaled wrapper; the disk-backed P00 path
// uses hooks before POST and after the transport-confirmed response.
func acquireSingleJobWithHooks(ctx context.Context,p *singleJobProbe,g *singleJobTransport,h singleJobSession,read jobProvenanceReader,sha string,reserved bool,before func(*scaleset.RunnerScaleSetMessage)error,after func()error)error{
 if p==nil || p.quarantined || p.attempted || g==nil || h==nil || read==nil || !reserved ||
  !jobSHA.MatchString(sha) || p.label!=g.label {
  return errors.New("single-job admission prerequisites missing")
 }
 if !g.matchesSession(h.Session()){return p.fail()}
 first,err:=read(ctx,p.runID,sha)
 if err!=nil{return p.fail()}
 if _,ok:=checkedJobEvidence(p,sha,first);!ok{return p.fail()}
 msg,err:=h.GetMessage(ctx,0,1)
 if err!=nil || msg==nil || !g.matchesSession(h.Session()){return p.fail()}
 // Re-read immutable workflow and current run/scope after polling.
 second,err:=read(ctx,p.runID,sha)
 if err!=nil{return p.fail()}
 e,ok:=checkedJobEvidence(p,sha,second)
 if !ok || !g.matchesSession(h.Session()){return p.fail()}
 if err:=g.authorize(p,msg,reserved,sha,e,second.Workflow);err!=nil{return p.fail()}
 if before!=nil && before(msg)!=nil{return p.fail()}
 if err:=p.acquire(ctx,h,reserved,msg);err!=nil || !g.acquisitionConfirmed(p){return p.fail()}
 if after!=nil && after()!=nil{return p.fail()}
 return nil
}
