package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/actions/scaleset"
	"github.com/jason22432150/ci-fleet-spec/internal/poc"
)

const runnerSuffix = "/_apis/distributedtask/pools/0/agents"

type jitEvidence struct {
	Lifecycle lifecycleEvidence `json:"lifecycle"`
	RunnerName string `json:"runner_name"`
	RunnerID int `json:"runner_id"`
	JITGenerated bool `json:"jit_generated"`
	IdentityVerified bool `json:"runner_identity_verified"`
	OfflineVerified bool `json:"offline_nonbusy_verified"`
	RunnerRemoved bool `json:"runner_removed"`
	RunnerAbsent bool `json:"runner_absent"`
	NativeOnline bool `json:"native_online,omitempty"`
	NativeExited bool `json:"native_exited,omitempty"`
}

type jitClient interface {
	lifecycleClient
	GenerateJitRunnerConfig(context.Context,*scaleset.RunnerScaleSetJitRunnerSetting,int)(*scaleset.RunnerScaleSetJitRunnerConfig,error)
	GetRunner(context.Context,int)(*scaleset.RunnerReference,error)
	GetRunnerByName(context.Context,string)(*scaleset.RunnerReference,error)
	RemoveRunner(context.Context,int64)error
}

// No runner start, session, job acquisition, or polling is possible here.
type jitTransport struct {
	*lifecycleTransport
	name string
	runnerID int
	jitSent,removeSent bool
}

func(t *jitTransport)RoundTrip(req *http.Request)(*http.Response,error){
	t.mu.Lock()
	ok:=t.permitsJIT(req)
	t.mu.Unlock()
	if !ok{return nil,errors.New("JIT transport denied request")}
	return t.base.next.RoundTrip(req)
}
func(t *jitTransport)permitsJIT(req *http.Request)bool{
	if t.permits(req){return true}
	u:=req.URL
	if u==nil || u.Scheme!="https" || u.User!=nil || u.Port()!="" || u.Fragment!="" || u.RawPath!="" || u.Opaque!="" || !strings.HasSuffix(strings.ToLower(u.Hostname()),".actions.githubusercontent.com") || t.ownedID<=0{return false}
	q,err:=url.ParseQuery(u.RawQuery)
	if err!=nil{return false}
	if req.Method==http.MethodGet && strings.HasSuffix(u.Path,runnerSuffix) && len(q)==2 && len(q["api-version"])==1 && q.Get("api-version")=="6.0-preview" && len(q["agentName"])==1 && q.Get("agentName")==t.name{return true}
	if !validLifecycleQuery(u){return false}
	if req.Method==http.MethodPost && strings.HasSuffix(u.Path,fmt.Sprintf("%s/%d/generatejitconfig",setSuffix,t.ownedID)) && !t.jitSent {
		t.jitSent=true
		return true
	}
	if t.runnerID<=0 || !strings.HasSuffix(u.Path,fmt.Sprintf("%s/%d",runnerSuffix,t.runnerID)){return false}
	if req.Method==http.MethodGet{return true}
	if req.Method==http.MethodDelete && !t.removeSent{
		t.removeSent=true
		return true
	}
	return false
}
func(t *jitTransport)authorizeRunner(id int){
	t.mu.Lock()
	defer t.mu.Unlock()
	t.runnerID=id
}

type restRunnerState struct {
	ID int `json:"id"`
	Name string `json:"name"`
	Status string `json:"status"`
	Busy *bool `json:"busy"`
}

func offlineRunner(s restRunnerState,id int,name string)bool{
	return id>0 && s.ID==id && s.Name==name && s.Status=="offline" && s.Busy!=nil && !*s.Busy
}
func restRunner(ctx context.Context,h *http.Client,token string,id int)(restRunnerState,error){
	var s restRunnerState
	if id<=0{return s,errors.New("invalid runner identity")}
	req,err:=http.NewRequestWithContext(ctx,http.MethodGet,fmt.Sprintf("https://api.github.com/repos/%s/actions/runners/%d",poc.AppSandboxName,id),nil)
	if err!=nil{return s,errors.New("runner status request failed")}
	req.Header.Set("Authorization","Bearer "+token)
	req.Header.Set("Accept","application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version","2022-11-28")
	resp,err:=h.Do(req)
	if err!=nil{return s,errors.New("runner status request failed")}
	defer resp.Body.Close()
	if resp.StatusCode!=http.StatusOK{return s,fmt.Errorf("runner status HTTP %d; retain resources",resp.StatusCode)}
	raw,err:=io.ReadAll(io.LimitReader(resp.Body,(1<<20)+1))
	if err!=nil || len(raw)>1<<20 || json.Unmarshal(raw,&s)!=nil{return s,errors.New("invalid runner status response")}
	return s,nil
}

func matchesRunner(r *scaleset.RunnerReference,name string,id,setID int)bool{
	return r!=nil && id>0 && setID>0 && r.ID==id && r.Name==name && r.RunnerScaleSetID==setID
}
func noJITJobs(s *scaleset.RunnerScaleSet,name string,id int)bool{
	if !matchesSet(s,name,id) || s.Statistics==nil{return false}
	v:=*s.Statistics
	if v.TotalRegisteredRunners<0 || v.TotalRegisteredRunners>1 || v.TotalIdleRunners<0 || v.TotalIdleRunners>v.TotalRegisteredRunners{return false}
	v.TotalRegisteredRunners=0
	v.TotalIdleRunners=0
	return v==(scaleset.RunnerScaleSetStatistic{})
}

func exerciseUnstartedJIT(ctx context.Context,c jitClient,setName,runnerName string,setID int,authorize func(int),checkScope func(context.Context)error,checkOffline func(context.Context,int)(restRunnerState,error),e *jitEvidence)error{
	return exerciseJITWithHook(ctx,c,setName,runnerName,setID,authorize,checkScope,checkOffline,e,nil)
}

type nativeJITHook func(context.Context,string,int,string,*jitEvidence)error

func exerciseJITWithHook(ctx context.Context,c jitClient,setName,runnerName string,setID int,authorize func(int),checkScope func(context.Context)error,checkOffline func(context.Context,int)(restRunnerState,error),e *jitEvidence,hook nativeJITHook)error{
	// The default path discards the config without launch. Live mode is separate.
	existing,err:=c.GetRunnerByName(ctx,runnerName)
	if err!=nil || existing!=nil{return errors.New("runner name not confirmed absent; retain set")}
	if err:=checkScope(ctx);err!=nil{return errors.New("scope changed before JIT; retain set")}
	response,err:=c.GenerateJitRunnerConfig(ctx,&scaleset.RunnerScaleSetJitRunnerSetting{Name:runnerName,WorkFolder:"_work"},setID)
	if err!=nil || response==nil{return errors.New("JIT creation outcome unknown; retain set")}
	config:=response.EncodedJITConfig
	hasConfig:=strings.TrimSpace(config)!=""
	response.EncodedJITConfig=""
	if response.Runner==nil || !matchesRunner(response.Runner,runnerName,response.Runner.ID,setID) || !hasConfig{return errors.New("JIT response identity or config invalid; retain set")}
	e.RunnerID=response.Runner.ID
	e.JITGenerated=true
	fmt.Fprintf(os.Stderr,"P00 JIT created runner=%s id=%d\n",runnerName,e.RunnerID)
	authorize(e.RunnerID)
	ref,err:=c.GetRunner(ctx,e.RunnerID)
	if err!=nil || !matchesRunner(ref,runnerName,e.RunnerID,setID){return errors.New("runner identity not verified; retain resources")}
	e.IdentityVerified=true
	if err:=checkScope(ctx);err!=nil{return errors.New("scope changed before removal; retain resources")}
	set,err:=c.GetRunnerScaleSetByID(ctx,setID)
	if err!=nil || !noJITJobs(set,setName,setID){return errors.New("zero jobs not verified; retain resources")}
	state,err:=checkOffline(ctx,e.RunnerID)
	if err!=nil{return err}
	if !offlineRunner(state,e.RunnerID,runnerName){return errors.New("runner offline/nonbusy state not verified; retain resources")}
	if hook!=nil{
		if err:=hook(ctx,config,e.RunnerID,runnerName,e);err!=nil{return err}
		config=""
		if !e.NativeOnline || !e.NativeExited{return errors.New("native evidence incomplete; retain resources")}
		if err:=checkScope(ctx);err!=nil{return errors.New("scope changed after native exit; retain resources")}
		ref,err=c.GetRunner(ctx,e.RunnerID)
		if err!=nil || !matchesRunner(ref,runnerName,e.RunnerID,setID){return errors.New("post-exit runner identity not verified; retain resources")}
		set,err=c.GetRunnerScaleSetByID(ctx,setID)
		if err!=nil || !noJITJobs(set,setName,setID){return errors.New("post-exit zero jobs not verified; retain resources")}
		state,err=checkOffline(ctx,e.RunnerID)
		if err!=nil || !offlineRunner(state,e.RunnerID,runnerName){return errors.New("post-exit offline/nonbusy state not verified; retain resources")}
	}
	config=""
	e.OfflineVerified=true
	if err:=c.RemoveRunner(ctx,int64(e.RunnerID));err!=nil{return errors.New("runner removal outcome unknown; retain set")}
	e.RunnerRemoved=true
	existing,err=c.GetRunnerByName(ctx,runnerName)
	if err!=nil || existing!=nil{return errors.New("runner absence not verified; retain set")}
	e.RunnerAbsent=true
	return nil
}

func runLocalJIT(ctx context.Context,appID,key string)error{return runLocalJITMode(ctx,appID,key,"")}

func runLocalJITMode(ctx context.Context,appID,key,helper string)error{
	var nonce [12]byte
	if _,err:=rand.Read(nonce[:]);err!=nil{return errors.New("cannot generate unique name")}
	suffix:=hex.EncodeToString(nonce[:])
	name:="ci-fleet-p00-empty-"+suffix
	runner:="fleet-p00-jit-"+suffix
	out:=jitEvidence{RunnerName:runner}
	fmt.Fprintf(os.Stderr,"P00 JIT planned set=%s runner=%s\n",name,runner)
	var stepErr error
	_,err:=poc.WithSandboxAppWriteToken(ctx,appID,key,true,func(token string)error{
		transport:=http.DefaultTransport.(*http.Transport).Clone()
		defer transport.CloseIdleConnections()
		gate:=&jitTransport{lifecycleTransport:&lifecycleTransport{base:smokeTransport{repo:poc.AppSandboxName,next:transport}},name:runner}
		noRedirect:=func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}
		h:=&http.Client{Transport:gate,Timeout:20*time.Second,CheckRedirect:noRedirect}
		rest:=&http.Client{Transport:transport,Timeout:15*time.Second,CheckRedirect:noRedirect}
		c,err:=scaleset.NewClientWithPersonalAccessToken(scaleset.NewClientWithPersonalAccessTokenConfig{GitHubConfigURL:"https://github.com/"+poc.AppSandboxName,PersonalAccessToken:token},scaleset.WithHTTPClient(h),scaleset.WithRetry(scaleset.RetryConfig{}),scaleset.WithLogger(slog.New(slog.DiscardHandler)))
		if err!=nil{return errors.New("SDK client setup failed")}
		sets,err:=c.ListRunnerScaleSets(ctx,1)
		if err!=nil || len(sets)!=0{stepErr=errors.New("JIT requires empty sandbox scale-set list; no new resources");return stepErr}
		scope:=func(ctx context.Context)error{_,err:=poc.CheckSandbox(ctx,poc.AppSandboxName,token);return err}
		var hook nativeJITHook
		if helper!=""{hook=func(ctx context.Context,config string,id int,name string,e *jitEvidence)error{
			return observeIdleNative(ctx,helper,config,id,name,func(ctx context.Context,id int)(restRunnerState,error){return restRunner(ctx,rest,token,id)},e)
		}}
		out.Lifecycle,stepErr=exerciseLifecycleWithOptions(ctx,c,name,gate.setID,scope,func(ctx context.Context,id int)error{
			return exerciseJITWithHook(ctx,c,name,runner,id,gate.authorizeRunner,scope,func(ctx context.Context,id int)(restRunnerState,error){return restRunner(ctx,rest,token,id)},&out,hook)
		},helper!="")
		return stepErr
	})
	if stepErr!=nil{return stepErr}
	if err!=nil{return err}
	return json.NewEncoder(os.Stdout).Encode(out)
}
