//go:build darwin || linux

package sdk

import (
 "context"
 "errors"
 "net/http"
 "strings"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// Trusted synchronous issuer contract. No consumer or token retained by
// the issuer, no asynchronous callback. Expiry comes from verified API
// response. The real adapter is internal only; never invoke it in CI.
type jobTokenLeaseIssuer func(context.Context,string,func(string,time.Time)error)error
func scopedJobTokenIssuer(appID,keyPath string,approved bool)jobTokenLeaseIssuer{
 return func(ctx context.Context,role string,consume func(string,time.Time)error)error{
  _,err:=poc.WithSandboxJobTokenLease(ctx,appID,keyPath,role,approved,consume)
  return err
 }
}
const singleJobAdmissionBudget=10*time.Minute
const tokenSafetyMargin=30*time.Second

// No bundle escapes the nested callbacks. Use one common deadline bounded
// by the earliest verified expiry, and keep all three tokens distinct.
func withSingleJobTokenBundle(ctx context.Context,issue jobTokenLeaseIssuer,consume func(context.Context,string,string,string)error)error{
 deny:=errors.New("single-job token bundle denied or outcome unknown")
 if ctx.Err()!=nil || issue==nil || consume==nil{return deny}
 bounded,cancel:=context.WithTimeout(ctx,singleJobAdmissionBudget);defer cancel()
 roles:=[]string{"write","job-read","job-dispatch"}
 var values [3]string
 defer func(){clear(values[:])}()
 var visit func(context.Context,int)error
 visit=func(parent context.Context,i int)error{
  if parent.Err()!=nil{return deny}
  if i==len(roles){
   if consume(parent,values[0],values[1],values[2])!=nil || parent.Err()!=nil{return deny}
   return nil
  }
  called,ok:=false,false
  err:=issue(parent,roles[i],func(token string,expiry time.Time)error{
   if called{ok=false;return deny}
   called=true
   now:=time.Now()
   if parent.Err()!=nil || len(token)==0 || len(token)>8192 ||
    strings.ContainsAny(token," \t\r\n\x00") || !expiry.After(now.Add(2*tokenSafetyMargin)) ||
    expiry.After(now.Add(65*time.Minute)){return deny}
   for k:=0;k<i;k++{if token==values[k]{return deny}}
   values[i]=token
   defer func(){values[i]=""}()
   lease,release:=context.WithDeadline(parent,expiry.Add(-tokenSafetyMargin));defer release()
   ok=visit(lease,i+1)==nil && lease.Err()==nil
   if !ok{return deny};return nil
  })
  if err!=nil || !called || !ok || parent.Err()!=nil{return deny}
  return nil
 }
 return visit(bounded,0)
}

type jobAdmissionDependencies struct{
 next http.RoundTripper
 scope jobCreationScopeCheck
 preflight jobDispatchPreflight
 read func(string)jobProvenanceReader
}
type admittedNativeJob struct{
 probe *singleJobProbe
 gate *singleJobTransport
 credential *jobJITCredential
}

// Bounded internal vertical slice through JIT ownership, NOT launch.
// Reserve token intent before issuance; no remote mutation until all
// leases are valid. Stop on first error; no retry/cleanup. All network
// dependencies remain injected and there is no live CLI wiring.
// Caller must finish stage preparation and obtain separate live approval
// before any future invocation against actual GitHub.
func orchestrateSingleJobAdmission(ctx context.Context,j *jobJournal,issue jobTokenLeaseIssuer,d jobAdmissionDependencies,permit *nativeAdmissionPermit)(*admittedNativeJob,error){
 deny:=errors.New("single-job admission incomplete; retain reservation")
 if j==nil || permit==nil || ctx.Err()!=nil || issue==nil || d.next==nil || d.scope==nil || d.preflight==nil || d.read==nil{return nil,deny}
 j.mu.Lock()
 n:=j.record
 if !j.admissionReadyLocked(permit) || n.Phase!="pre_create" || n.TokenExchangeAttempted || n.APICreation ||
  n.RepositoryID!=jobProbeRepoID || n.SetID!=0 || n.RunID!=0 || !jobProbeLabel.MatchString(n.Label) ||
  !jobSHA.MatchString(n.Commit){j.mu.Unlock();return nil,deny}
 n.TokenExchangeAttempted=true
 if j.write(n)!=nil{j.mu.Unlock();return nil,deny}
 j.mu.Unlock()
 ctx,cancel:=context.WithDeadline(ctx,time.Unix(permit.approval.ExpiresUnix,0));defer cancel()
 var result *admittedNativeJob
 err:=withSingleJobTokenBundle(ctx,issue,func(bounded context.Context,admin,readToken,dispatch string)error{
  read:=d.read(readToken)
  if read==nil{return deny}
  j.mu.Lock()
  n:=j.record
  if bounded.Err()!=nil || !j.admissionReadyLocked(permit) || n.Phase!="pre_create" || !n.TokenExchangeAttempted || n.TokenBundleVerified{
   j.mu.Unlock();return deny
  }
  n.TokenBundleVerified=true
  if j.write(n)!=nil{j.mu.Unlock();return deny}
  j.mu.Unlock()
  if createSingleJobSetJournaled(bounded,j,d.next,admin,d.scope,true)!=nil ||
   bootstrapSingleJobJournaled(bounded,j,d.next,admin,d.scope,true)!=nil ||
   dispatchSingleJobJournaled(bounded,j,d.next,dispatch,readToken,d.preflight,read,true)!=nil{return deny}
  j.mu.Lock()
  n=j.record;g,h:=j.sessionGate,j.session
  j.mu.Unlock()
  p,err:=newSingleJobProbe(n.RunID,n.Label)
  if err!=nil || g==nil || h==nil || acquireSingleJobJournaled(bounded,p,g,h,read,n.Commit,j)!=nil{return deny}
  c,err:=issueSingleJobJITJournaled(bounded,j,p,g,n.Commit,d.next,admin,d.scope,read,true)
  if err!=nil || c==nil{return deny}
  if bindSingleJobNativeStageWithDigest(bounded,j,p,g,n.Commit,permit.stage.path,permit.stage.uid,permit.approval.ListenerSHA,true,true)!=nil{return deny}
  result=&admittedNativeJob{probe:p,gate:g,credential:c}
  return nil
 })
 if err!=nil || result==nil{
  // A late issuer error or expiry can follow successful JIT issuance.
  // Burn the local credential; keep remote resources for reconciliation.
  j.mu.Lock()
  if j.credential!=nil{j.credential.probe.quarantined=true;j.credential.discard();j.credential=nil}
  j.mu.Unlock()
  return nil,deny
 }
 return result,nil
}
