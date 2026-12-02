//go:build darwin || linux

package sdk

import (
 "context"
 "errors"
 "net/http"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// Caller holds j.mu. Exact SDK session remains in controller memory.
// No queue traffic is allowed before a verified dispatch is persisted.
func(j *jobJournal)sessionReadyLocked()bool{
 g:=j.sessionGate
 if g==nil || j.session==nil{return false}
 g.mu.Lock();defer g.mu.Unlock()
 return g.holdPoll && !g.pollSent && !g.acquireSent && g.eventPhase==nil &&
  g.setID==j.record.SetID && g.label==j.record.Label && g.matchesSession(j.session.Session())
}

// Reserve a single session creation before dispatch, while the set is
// still empty. Unknown results are retained; no automatic session close,
// replay, or recovery. This adapter has no live CLI.
func bootstrapSingleJobJournaled(ctx context.Context,j *jobJournal,next http.RoundTripper,token string,check jobCreationScopeCheck,approved bool)error{
 deny:=errors.New("job session not verified; retain reservation and do not replay")
 if j==nil || next==nil || token=="" || check==nil || !approved{return deny}
 j.mu.Lock();defer j.mu.Unlock()
 n:=j.record
 if ctx.Err()!=nil || j.failed || n.Phase!="set_created" || !n.APICreation || !n.SetAPIVerified ||
  !n.SessionRequired || n.SessionAPIVerified || n.DispatchAPIVerified || n.RepositoryID!=jobProbeRepoID ||
  n.SetID<=0 || n.RunID!=0 || j.session!=nil || j.sessionGate!=nil ||
  !jobProbeLabel.MatchString(n.Label) || !jobSHA.MatchString(n.Commit){return deny}
 n.Phase="session_intent"
 if j.write(n)!=nil{return deny}
 if check(ctx,token)!=nil || ctx.Err()!=nil{return deny}
 h,g,err:=bootstrapSingleJobSessionWithGate(ctx,next,token,n.Label,n.SetID,true,true,func()error{return check(ctx,token)})
 if err!=nil || h==nil || g==nil || !g.matchesSession(h.Session()){return deny}
 if check(ctx,token)!=nil || ctx.Err()!=nil{return deny}
 n=j.record;n.Phase="session_ready";n.SessionAPIVerified=true
 if j.write(n)!=nil{return deny}
 j.session=h;j.sessionGate=g
 return nil
}

func bootstrapSingleJobScoped(ctx context.Context,j *jobJournal,next http.RoundTripper,token string,approved bool)error{
 return bootstrapSingleJobJournaled(ctx,j,next,token,func(ctx context.Context,token string)error{
  _,err:=poc.CheckSandbox(ctx,poc.AppSandboxName,token);return err
 },approved)
}
