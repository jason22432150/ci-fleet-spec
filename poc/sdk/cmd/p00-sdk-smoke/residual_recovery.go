package main

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "log/slog"
 "net/http"
 "os"
 "strings"
 "sync"
 "time"

 "github.com/actions/scaleset"
 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// Incident-specific recovery, not a general orphan deletion mechanism.
const residualSetName="ci-fleet-p00-empty-867d5ad0bc70e685bf1efb1e"
const residualRunnerName="fleet-p00-jit-867d5ad0bc70e685bf1efb1e"
const residualSetID=5
const residualRunnerID=3

type residualTarget struct {setName,runnerName string;setID,runnerID int}
func firstResidual()residualTarget{return residualTarget{residualSetName,residualRunnerName,residualSetID,residualRunnerID}}
func secondResidual()residualTarget{return residualTarget{"ci-fleet-p00-empty-b97b71cb987b58eade310e98","fleet-p00-jit-b97b71cb987b58eade310e98",6,4}}

type residualTransport struct {
 target residualTarget
 base smokeTransport
 mu sync.Mutex
 runnerAllowed,setAllowed,runnerSent,setSent bool
}
func(t *residualTransport)RoundTrip(req *http.Request)(*http.Response,error){
 t.mu.Lock()
 ok:=t.permits(req)
 t.mu.Unlock()
 if !ok{return nil,errors.New("residual recovery request denied")}
 return t.base.next.RoundTrip(req)
}
func(t *residualTransport)permits(req *http.Request)bool{
 target:=t.target
 if target==(residualTarget{}){target=firstResidual()}
 u:=req.URL
 if u==nil || u.Opaque!=""{return false}
 if t.base.permits(req){
  if req.Method==http.MethodPost{return true} // exact credential exchanges only
  return req.Method==http.MethodGet && len(u.Query()["runnerGroupId"])==1 && u.Query().Get("runnerGroupId")=="1"
 }
 if u.Scheme!="https" || u.User!=nil || u.Port()!="" || u.Fragment!="" || u.RawPath!="" || !strings.HasSuffix(strings.ToLower(u.Hostname()),".actions.githubusercontent.com"){return false}
 q:=u.Query()
 if req.Method==http.MethodGet && strings.HasSuffix(u.Path,runnerSuffix) && len(q)==2 && len(q["api-version"])==1 && q.Get("api-version")=="6.0-preview" && len(q["agentName"])==1 && q.Get("agentName")==target.runnerName{return true}
 if !validLifecycleQuery(u){return false}
 if strings.HasSuffix(u.Path,fmt.Sprintf("%s/%d",runnerSuffix,target.runnerID)){
  if req.Method==http.MethodGet{return true}
  if req.Method==http.MethodDelete && t.runnerAllowed && !t.runnerSent{t.runnerSent=true;return true}
 }
 if strings.HasSuffix(u.Path,fmt.Sprintf("%s/%d",setSuffix,target.setID)){
  if req.Method==http.MethodGet{return true}
  if req.Method==http.MethodDelete && t.runnerSent && t.setAllowed && !t.setSent{t.setSent=true;return true}
 }
 return false
}
func(t *residualTransport)allowRunner(){t.mu.Lock();defer t.mu.Unlock();t.runnerAllowed=true}
func(t *residualTransport)allowSet(){t.mu.Lock();defer t.mu.Unlock();t.setAllowed=true}

type residualEvidence struct{
 SetID int `json:"set_id"`
 RunnerID int `json:"runner_id"`
 IdentityVerified bool `json:"identity_verified"`
 OfflineVerified bool `json:"offline_nonbusy_verified"`
 RunnerRemoved bool `json:"runner_removed"`
 RunnerAbsent bool `json:"runner_absent"`
 SetEmpty bool `json:"set_empty_verified"`
 SetRemoved bool `json:"set_removed"`
 SetAbsent bool `json:"set_absent"`
}

func recoverResidual(ctx context.Context,c jitClient,scope func(context.Context)error,read func(context.Context,int)(restRunnerState,error),allowRunner,allowSet func())(residualEvidence,error){
 return recoverResidualTarget(ctx,c,firstResidual(),scope,read,allowRunner,allowSet)
}
func recoverResidualTarget(ctx context.Context,c jitClient,target residualTarget,scope func(context.Context)error,read func(context.Context,int)(restRunnerState,error),allowRunner,allowSet func())(residualEvidence,error){
 if target!=firstResidual() && target!=secondResidual(){return residualEvidence{},errors.New("unapproved incident")}
 e:=residualEvidence{SetID:target.setID,RunnerID:target.runnerID}
 if err:=scope(ctx);err!=nil{return e,errors.New("recovery scope not verified")}
 list,err:=c.ListRunnerScaleSets(ctx,1)
 if err!=nil || len(list)!=1 || !matchesSet(&list[0],target.setName,target.setID){return e,errors.New("exclusive incident set not verified; no removal")}
 ref,err:=c.GetRunner(ctx,target.runnerID)
 if err!=nil || !matchesRunner(ref,target.runnerName,target.runnerID,target.setID){return e,errors.New("incident runner identity not verified")}
 byName,err:=c.GetRunnerByName(ctx,target.runnerName)
 if err!=nil || !matchesRunner(byName,target.runnerName,target.runnerID,target.setID){return e,errors.New("incident runner name lookup mismatch")}
 e.IdentityVerified=true
 if err:=scope(ctx);err!=nil{return e,errors.New("scope changed before runner removal")}
 set,err:=c.GetRunnerScaleSetByID(ctx,target.setID)
 if err!=nil || !noJITJobs(set,target.setName,target.setID) || set.Statistics.TotalRegisteredRunners!=1{return e,errors.New("incident set nonbusy single-runner state not verified")}
 state,err:=read(ctx,target.runnerID)
 if err!=nil || !offlineRunner(state,target.runnerID,target.runnerName){return e,errors.New("incident runner offline/nonbusy not verified")}
 e.OfflineVerified=true
 allowRunner()
 if err:=c.RemoveRunner(ctx,int64(target.runnerID));err!=nil{return e,errors.New("runner removal outcome unknown; retain set; do not retry")}
 e.RunnerRemoved=true
 ref,err=c.GetRunnerByName(ctx,target.runnerName)
 if err!=nil || ref!=nil{return e,errors.New("runner absence not verified; retain set")}
 e.RunnerAbsent=true
 if err:=scope(ctx);err!=nil{return e,errors.New("scope changed before set removal")}
 set,err=c.GetRunnerScaleSetByID(ctx,target.setID)
 if err!=nil || !matchesSet(set,target.setName,target.setID) || !emptySet(set){return e,errors.New("post-removal set not empty or unknown; retain set")}
 e.SetEmpty=true
 allowSet()
 if err:=c.DeleteRunnerScaleSet(ctx,target.setID);err!=nil{return e,errors.New("set removal outcome unknown; inspect manually")}
 e.SetRemoved=true
 list,err=c.ListRunnerScaleSets(ctx,1)
 if err!=nil{return e,errors.New("set absence not verified")}
 for _,s:=range list{if s.ID==target.setID || strings.EqualFold(s.Name,target.setName){return e,errors.New("incident set still present")}}
 e.SetAbsent=true
 return e,nil
}

func runResidualRecovery(ctx context.Context,appID,key string)error{return runResidualRecoveryTarget(ctx,appID,key,firstResidual())}
func runResidualRecoveryTarget(ctx context.Context,appID,key string,target residualTarget)error{
 if target!=firstResidual() && target!=secondResidual(){return errors.New("unapproved incident")}
 var out residualEvidence
 var stepErr error
 _,err:=poc.WithSandboxAppWriteToken(ctx,appID,key,true,func(token string)error{
  transport:=http.DefaultTransport.(*http.Transport).Clone()
  defer transport.CloseIdleConnections()
  gate:=&residualTransport{target:target,base:smokeTransport{repo:poc.AppSandboxName,next:transport}}
  noRedirect:=func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}
  h:=&http.Client{Transport:gate,Timeout:20*time.Second,CheckRedirect:noRedirect}
  rest:=&http.Client{Transport:transport,Timeout:15*time.Second,CheckRedirect:noRedirect}
  c,err:=scaleset.NewClientWithPersonalAccessToken(scaleset.NewClientWithPersonalAccessTokenConfig{GitHubConfigURL:"https://github.com/"+poc.AppSandboxName,PersonalAccessToken:token},scaleset.WithHTTPClient(h),scaleset.WithRetry(scaleset.RetryConfig{}),scaleset.WithLogger(slog.New(slog.DiscardHandler)))
  if err!=nil{return errors.New("recovery SDK setup failed")}
  out,stepErr=recoverResidualTarget(ctx,c,target,func(ctx context.Context)error{_,err:=poc.CheckSandbox(ctx,poc.AppSandboxName,token);return err},func(ctx context.Context,id int)(restRunnerState,error){return restRunner(ctx,rest,token,id)},gate.allowRunner,gate.allowSet)
  return stepErr
 })
 // Partial boolean evidence is safe and useful after an ambiguous mutation.
 if out.SetID!=0{if e:=json.NewEncoder(os.Stdout).Encode(out);e!=nil{return errors.New("recovery evidence output failed")}}
 if stepErr!=nil{return stepErr}
 return err
}
