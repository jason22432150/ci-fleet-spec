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

type residualTransport struct {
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
 u:=req.URL
 if u==nil || u.Opaque!=""{return false}
 if t.base.permits(req){
  if req.Method==http.MethodPost{return true} // exact credential exchanges only
  return req.Method==http.MethodGet && len(u.Query()["runnerGroupId"])==1 && u.Query().Get("runnerGroupId")=="1"
 }
 if u.Scheme!="https" || u.User!=nil || u.Port()!="" || u.Fragment!="" || u.RawPath!="" || !strings.HasSuffix(strings.ToLower(u.Hostname()),".actions.githubusercontent.com"){return false}
 q:=u.Query()
 if req.Method==http.MethodGet && strings.HasSuffix(u.Path,runnerSuffix) && len(q)==2 && len(q["api-version"])==1 && q.Get("api-version")=="6.0-preview" && len(q["agentName"])==1 && q.Get("agentName")==residualRunnerName{return true}
 if !validLifecycleQuery(u){return false}
 if strings.HasSuffix(u.Path,fmt.Sprintf("%s/%d",runnerSuffix,residualRunnerID)){
  if req.Method==http.MethodGet{return true}
  if req.Method==http.MethodDelete && t.runnerAllowed && !t.runnerSent{t.runnerSent=true;return true}
 }
 if strings.HasSuffix(u.Path,fmt.Sprintf("%s/%d",setSuffix,residualSetID)){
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
 e:=residualEvidence{SetID:residualSetID,RunnerID:residualRunnerID}
 if err:=scope(ctx);err!=nil{return e,errors.New("recovery scope not verified")}
 list,err:=c.ListRunnerScaleSets(ctx,1)
 if err!=nil || len(list)!=1 || !matchesSet(&list[0],residualSetName,residualSetID){return e,errors.New("exclusive incident set not verified; no removal")}
 ref,err:=c.GetRunner(ctx,residualRunnerID)
 if err!=nil || !matchesRunner(ref,residualRunnerName,residualRunnerID,residualSetID){return e,errors.New("incident runner identity not verified")}
 byName,err:=c.GetRunnerByName(ctx,residualRunnerName)
 if err!=nil || !matchesRunner(byName,residualRunnerName,residualRunnerID,residualSetID){return e,errors.New("incident runner name lookup mismatch")}
 e.IdentityVerified=true
 if err:=scope(ctx);err!=nil{return e,errors.New("scope changed before runner removal")}
 set,err:=c.GetRunnerScaleSetByID(ctx,residualSetID)
 if err!=nil || !noJITJobs(set,residualSetName,residualSetID) || set.Statistics.TotalRegisteredRunners!=1{return e,errors.New("incident set nonbusy single-runner state not verified")}
 state,err:=read(ctx,residualRunnerID)
 if err!=nil || !offlineRunner(state,residualRunnerID,residualRunnerName){return e,errors.New("incident runner offline/nonbusy not verified")}
 e.OfflineVerified=true
 allowRunner()
 if err:=c.RemoveRunner(ctx,int64(residualRunnerID));err!=nil{return e,errors.New("runner removal outcome unknown; retain set; do not retry")}
 e.RunnerRemoved=true
 ref,err=c.GetRunnerByName(ctx,residualRunnerName)
 if err!=nil || ref!=nil{return e,errors.New("runner absence not verified; retain set")}
 e.RunnerAbsent=true
 if err:=scope(ctx);err!=nil{return e,errors.New("scope changed before set removal")}
 set,err=c.GetRunnerScaleSetByID(ctx,residualSetID)
 if err!=nil || !matchesSet(set,residualSetName,residualSetID) || !emptySet(set){return e,errors.New("post-removal set not empty or unknown; retain set")}
 e.SetEmpty=true
 allowSet()
 if err:=c.DeleteRunnerScaleSet(ctx,residualSetID);err!=nil{return e,errors.New("set removal outcome unknown; inspect manually")}
 e.SetRemoved=true
 list,err=c.ListRunnerScaleSets(ctx,1)
 if err!=nil{return e,errors.New("set absence not verified")}
 for _,s:=range list{if s.ID==residualSetID || strings.EqualFold(s.Name,residualSetName){return e,errors.New("incident set still present")}}
 e.SetAbsent=true
 return e,nil
}

func runResidualRecovery(ctx context.Context,appID,key string)error{
 var out residualEvidence
 var stepErr error
 _,err:=poc.WithSandboxAppWriteToken(ctx,appID,key,true,func(token string)error{
  transport:=http.DefaultTransport.(*http.Transport).Clone()
  defer transport.CloseIdleConnections()
  gate:=&residualTransport{base:smokeTransport{repo:poc.AppSandboxName,next:transport}}
  noRedirect:=func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}
  h:=&http.Client{Transport:gate,Timeout:20*time.Second,CheckRedirect:noRedirect}
  rest:=&http.Client{Transport:transport,Timeout:15*time.Second,CheckRedirect:noRedirect}
  c,err:=scaleset.NewClientWithPersonalAccessToken(scaleset.NewClientWithPersonalAccessTokenConfig{GitHubConfigURL:"https://github.com/"+poc.AppSandboxName,PersonalAccessToken:token},scaleset.WithHTTPClient(h),scaleset.WithRetry(scaleset.RetryConfig{}),scaleset.WithLogger(slog.New(slog.DiscardHandler)))
  if err!=nil{return errors.New("recovery SDK setup failed")}
  out,stepErr=recoverResidual(ctx,c,func(ctx context.Context)error{_,err:=poc.CheckSandbox(ctx,poc.AppSandboxName,token);return err},func(ctx context.Context,id int)(restRunnerState,error){return restRunner(ctx,rest,token,id)},gate.allowRunner,gate.allowSet)
  return stepErr
 })
 // Partial boolean evidence is safe and useful after an ambiguous mutation.
 if out.SetID!=0{if e:=json.NewEncoder(os.Stdout).Encode(out);e!=nil{return errors.New("recovery evidence output failed")}}
 if stepErr!=nil{return stepErr}
 return err
}
