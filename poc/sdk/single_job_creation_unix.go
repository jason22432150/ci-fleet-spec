//go:build darwin || linux

package sdk

import (
 "context"
 "errors"
 "log/slog"
 "net/http"

 "github.com/actions/scaleset"
 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// Internal integration only; no live CLI. The future controller must supply
// the real scoped token verifier and obtain explicit authorization before
// any live invocation. Tests use synthetic transport and scope checks.
type jobCreationScopeCheck func(context.Context,string)error

func createSingleJobSetJournaled(ctx context.Context,j *jobJournal,next http.RoundTripper,token string,check jobCreationScopeCheck,approved bool)error{
 deny:=errors.New("set creation not verified; retain reservation and do not replay")
 if j==nil || next==nil || token=="" || check==nil || !approved{return deny}
 j.mu.Lock();defer j.mu.Unlock()
 n:=j.record
 if ctx.Err()!=nil || j.failed || n.Phase!="pre_create" || n.RepositoryID!=jobProbeRepoID ||
  n.SetID!=0 || n.RunID!=0 || !jobProbeLabel.MatchString(n.Label) || !jobSHA.MatchString(n.Commit){return deny}
 // Reserve the one-shot attempt before any exchange or remote mutation.
 n.Phase="create_intent";n.APICreation=true;n.SessionRequired=true
 if j.write(n)!=nil{return deny}
 if check(ctx,token)!=nil{return deny}
 parent:=&jobBootstrapParent{next:next,installation:token,emptyList:true}
 c,err:=scaleset.NewClientWithPersonalAccessToken(scaleset.NewClientWithPersonalAccessTokenConfig{GitHubConfigURL:sandboxConfigURL,PersonalAccessToken:token},scaleset.WithHTTPClient(bootstrapJobHTTP(parent)),scaleset.WithRetry(scaleset.RetryConfig{}),scaleset.WithLogger(slog.New(slog.DiscardHandler)))
 if err!=nil{return deny}
 sets,err:=c.ListRunnerScaleSets(ctx,1)
 if err!=nil || !parent.listOK || len(sets)!=0{return deny}
 if ctx.Err()!=nil || check(ctx,token)!=nil{return deny}
 gate:=&jobCreationGate{next:next,base:parent.base,admin:parent.admin,label:n.Label}
 parent.mu.Lock();parent.creation=gate;parent.mu.Unlock()
 created,err:=c.CreateRunnerScaleSet(ctx,plannedJobSet(n.Label))
 if err!=nil || !gate.createSent || gate.id<=0 || !gate.matches(created) || created.ID!=gate.id{return deny}
 // Keep the observed ID even if the verification GET is inconclusive.
 n=j.record;n.SetID=gate.id;n.Phase="set_create_received"
 if j.write(n)!=nil{return deny}
 current,err:=c.GetRunnerScaleSetByID(ctx,gate.id)
 if err!=nil || !gate.verified || !gate.matches(current) || current.ID!=gate.id ||
  current.Statistics==nil || *current.Statistics!=(scaleset.RunnerScaleSetStatistic{}){return deny}
 if ctx.Err()!=nil || check(ctx,token)!=nil{return deny}
 n=j.record;n.Phase="set_created";n.SetAPIVerified=true
 return j.write(n)
}

// Controller-facing internal binding; no caller-supplied scope callback.
// Still not reachable from the live CLI; requires scoped token issuance.
func createSingleJobSetScoped(ctx context.Context,j *jobJournal,next http.RoundTripper,token string,approved bool)error{
 return createSingleJobSetJournaled(ctx,j,next,token,func(ctx context.Context,token string)error{
  _,err:=poc.CheckSandbox(ctx,poc.AppSandboxName,token)
  return err
 },approved)
}
