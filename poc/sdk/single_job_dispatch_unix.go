//go:build darwin || linux

package sdk

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "net/http"
 "strings"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

const jobDispatchURL="https://api.github.com/repos/"+jobProbeOwner+"/"+jobProbeRepo+"/actions/workflows/p00-job.yml/dispatches"
const jobDispatchVersion="2026-03-10"

// The preflight must independently verify the fixed repository ID and
// private scope for both distinct tokens, active reviewed workflow, main
// head SHA and exact immutable contents. Not wired to a live CLI yet.
// A mutable branch can still change after preflight; verify the actual run
// and never provision a runner for a mismatched commit.
type jobDispatchPreflight func(context.Context,string,string,string)([]byte,error)

// One dispatch only, from an API-confirmed set journal. The separately
// scoped Actions-write token is not provisioned by this code. A receipt
// is not admission; verified run provenance is required before reservation.
// The injected transport and readers are trusted controller dependencies.
func dispatchSingleJobJournaled(ctx context.Context,j *jobJournal,next http.RoundTripper,writeToken,readToken string,preflight jobDispatchPreflight,read jobProvenanceReader,approved bool)error{
 deny:=errors.New("job dispatch not verified; retain reservation and do not replay")
 if j==nil || next==nil || preflight==nil || read==nil || !approved ||
  writeToken=="" || readToken=="" || writeToken==readToken{return deny}
 j.mu.Lock();defer j.mu.Unlock()
 n:=j.record
 if ctx.Err()!=nil || j.failed || !n.APICreation || !n.SetAPIVerified ||
  n.DispatchAPIVerified || n.RepositoryID!=jobProbeRepoID || n.SetID<=0 || n.RunID!=0 ||
  !jobProbeLabel.MatchString(n.Label) || !jobSHA.MatchString(n.Commit){return deny}
 // Real creation requires a durable session before dispatch. The legacy
 // isolated dispatch fixtures use the older set_created phase only.
 bound:=n.SessionRequired || n.SessionAPIVerified
 if bound{
  if n.Phase!="session_ready" || !n.SessionAPIVerified || !j.sessionReadyLocked(){return deny}
 }else if n.Phase!="set_created"{return deny}
 n.Phase="dispatch_intent"
 if j.write(n)!=nil{return deny}
 workflow,err:=preflight(ctx,writeToken,readToken,n.Commit)
 if err!=nil || ctx.Err()!=nil || !bytes.Equal(workflow,reviewedJobWorkflow){return deny}
 body,err:=json.Marshal(struct{
  Ref string `json:"ref"`
  Inputs map[string]string `json:"inputs"`
 }{"main",map[string]string{"nonce":strings.TrimPrefix(n.Label,"ci-fleet-p00-job-")}})
 if err!=nil{return deny}
 req,err:=http.NewRequestWithContext(ctx,http.MethodPost,jobDispatchURL,bytes.NewReader(body))
 if err!=nil{return deny}
 req.Header.Set("Authorization","Bearer "+writeToken)
 req.Header.Set("Accept","application/vnd.github+json")
 req.Header.Set("Content-Type","application/json")
 req.Header.Set("X-GitHub-Api-Version",jobDispatchVersion)
 req.GetBody=nil
 // No redirects, retry, or alternative lookup by time/name. Only the
 // documented 200 response with an exact run ID is acceptable.
 resp,err:=bootstrapJobHTTP(next).Do(req)
 if err!=nil || resp==nil{return deny}
 if resp.Body==nil{return deny}
 defer resp.Body.Close()
 if resp.StatusCode!=http.StatusOK{return deny}
 var receipt struct{
  ID int64 `json:"workflow_run_id"`
  URL string `json:"run_url"`
  HTML string `json:"html_url"`
 }
 if !boundedJobResponse(resp,65536,&receipt) || receipt.ID<=0 ||
  receipt.URL!=fmt.Sprintf("https://api.github.com/repos/%s/%s/actions/runs/%d",jobProbeOwner,jobProbeRepo,receipt.ID) ||
  receipt.HTML!=fmt.Sprintf("https://github.com/%s/%s/actions/runs/%d",jobProbeOwner,jobProbeRepo,receipt.ID){return deny}
 n=j.record;n.Phase="dispatch_received";n.RunID=receipt.ID
 if j.write(n)!=nil{return deny}
 p,err:=newSingleJobProbe(receipt.ID,n.Label)
 if err!=nil{return deny}
 evidence,err:=read(ctx,receipt.ID,n.Commit)
 if err!=nil || ctx.Err()!=nil{return deny}
 if _,ok:=checkedJobEvidence(p,n.Commit,evidence);!ok{return deny}
 n=j.record;n.Phase="reserved";n.DispatchAPIVerified=true
 if bound && !j.sessionReadyLocked(){return deny}
 if j.write(n)!=nil{return deny}
 if bound{
  j.sessionGate.mu.Lock()
  j.sessionGate.holdPoll=false
  j.sessionGate.mu.Unlock()
 }
 return nil
}

// Controller-facing internal binding. The real GET-only preflight and run
// reader replace fixture callbacks; no live CLI or token issuer is added.
func dispatchSingleJobScoped(ctx context.Context,j *jobJournal,next http.RoundTripper,writeToken,readToken string,approved bool)error{
 if j==nil{return errors.New("journal-bound session required")}
 j.mu.Lock();ready:=j.record.SessionRequired && j.record.SessionAPIVerified && j.record.Phase=="session_ready";j.mu.Unlock()
 if !ready{return errors.New("journal-bound session required")}
 return dispatchSingleJobJournaled(ctx,j,next,writeToken,readToken,poc.ReadSandboxDispatchPreflight,scopedJobReader(readToken),approved)
}
