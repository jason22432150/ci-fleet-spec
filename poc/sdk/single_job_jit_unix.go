//go:build darwin || linux

package sdk

import (
 "context"
 "crypto/sha256"
 "errors"
 "log/slog"
 "net/http"
 "strings"

 "github.com/actions/scaleset"
)

// Internal memory-only credential, never serialized or printed. No launch
// function is exposed by this step; a later controller must consume it
// through a durable one-shot native handoff. Go cannot guarantee erasure.
type jobJITCredential struct{
 journal *jobJournal
 probe *singleJobProbe
 gate *singleJobTransport
 runnerID int
 value string
}
func(c *jobJITCredential)discard(){if c!=nil{c.value=""}}

func issueSingleJobJITJournaled(ctx context.Context,j *jobJournal,p *singleJobProbe,g *singleJobTransport,sha string,next http.RoundTripper,token string,check jobCreationScopeCheck,read jobProvenanceReader,approved bool)(*jobJITCredential,error){
 deny:=errors.New("JIT ownership not verified; retain reservation and do not replay")
 if j==nil || p==nil || g==nil || next==nil || token=="" || check==nil || read==nil || !approved{return nil,deny}
 j.mu.Lock();defer j.mu.Unlock()
 n:=j.record
 if ctx.Err()!=nil || j.failed || n.Phase!="acquired" || !n.APICreation || !n.SetAPIVerified ||
  !n.DispatchAPIVerified || n.JITAPIVerified || n.RepositoryID!=jobProbeRepoID ||
  n.RunnerID!=0 || p.runnerID!=0 || p.started || p.completed || !j.identity(p,g,sha) ||
  !jobProbeLabel.MatchString(n.Label) || !jobSHA.MatchString(sha) ||
  n.RequestID!=p.requestID || n.MessageID!=p.admissionMessageID || !g.acquisitionConfirmed(p){return nil,deny}
 // All later failures leave the attempt fenced. No implicit replay.
 n.Phase="jit_intent"
 if j.write(n)!=nil{p.quarantined=true;return nil,deny}
 success:=false
 defer func(){if !success{p.quarantined=true}}()
 recheck:=func()bool{
  if ctx.Err()!=nil || check(ctx,token)!=nil{return false}
  evidence,err:=read(ctx,p.runID,sha)
  if err!=nil{return false}
  _,ok:=checkedJobEvidence(p,sha,evidence)
  return ok && ctx.Err()==nil
 }
 if !recheck(){return nil,deny}
 gate:=&jobJITGate{next:next,label:n.Label,name:"fleet-p00-jit-"+strings.TrimPrefix(n.Label,"ci-fleet-p00-job-"),setID:n.SetID}
 parent:=&jobBootstrapParent{next:next,installation:token,jit:gate}
 c,err:=scaleset.NewClientWithPersonalAccessToken(scaleset.NewClientWithPersonalAccessTokenConfig{GitHubConfigURL:sandboxConfigURL,PersonalAccessToken:token},scaleset.WithHTTPClient(bootstrapJobHTTP(parent)),scaleset.WithRetry(scaleset.RetryConfig{}),scaleset.WithLogger(slog.New(slog.DiscardHandler)))
 if err!=nil{return nil,deny}
 sets,err:=c.ListRunnerScaleSets(ctx,1)
 if err!=nil || !parent.listOK || len(sets)!=1 || sets[0].ID!=n.SetID{return nil,deny}
 existing,err:=c.GetRunnerByName(ctx,gate.name)
 if err!=nil || existing!=nil || !gate.absentOK || !recheck(){return nil,deny}
 response,err:=c.GenerateJitRunnerConfig(ctx,gate.settings(),n.SetID)
 if err!=nil || response==nil{return nil,deny}
 value:=response.EncodedJITConfig;response.EncodedJITConfig=""
 if !gate.jitSent || !gate.matchesRef(response.Runner) || response.Runner.ID!=gate.id ||
  !validJobJIT(value) || sha256.Sum256([]byte(value))!=gate.digest{return nil,deny}
 // Persist only the nonsecret ID before the independent lookup.
 n=j.record;n.Phase="jit_received";n.RunnerID=gate.id
 if j.write(n)!=nil{return nil,deny}
 ref,err:=c.GetRunner(ctx,gate.id)
 if err!=nil || !gate.refOK || !gate.matchesRef(ref) || ref.ID!=gate.id || !recheck(){return nil,deny}
 if p.bindRunner(gate.id,gate.name)!=nil{return nil,deny}
 n=j.record;n.Phase="jit_verified";n.JITAPIVerified=true
 if j.write(n)!=nil{return nil,deny}
 success=true
 credential:=&jobJITCredential{journal:j,probe:p,gate:g,runnerID:gate.id,value:value}
 j.credential=credential
 return credential,nil
}
