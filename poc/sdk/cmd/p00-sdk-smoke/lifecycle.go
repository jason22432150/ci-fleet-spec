package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/actions/scaleset"
	"github.com/jason22432150/ci-fleet-spec/internal/poc"
)

const setSuffix = "/_apis/runtime/runnerscalesets"

type lifecycleClient interface {
	ListRunnerScaleSets(context.Context,int)([]scaleset.RunnerScaleSet,error)
	CreateRunnerScaleSet(context.Context,*scaleset.RunnerScaleSet)(*scaleset.RunnerScaleSet,error)
	GetRunnerScaleSetByID(context.Context,int)(*scaleset.RunnerScaleSet,error)
	DeleteRunnerScaleSet(context.Context,int)error
}

type lifecycleEvidence struct {
	Name string `json:"name"`
	ID int `json:"id"`
	Created bool `json:"created"`
	EmptyVerified bool `json:"empty_verified"`
	Deleted bool `json:"deleted"`
	AbsentAfterDelete bool `json:"absent_after_delete"`
}

// The transport permits one creation request and one deletion request for the
// specific ID authorized by a fresh identity/empty-state check, never sessions
// or runner operations. The caller uses a unique name and an inactive sandbox.
type lifecycleTransport struct {
	base smokeTransport
	mu sync.Mutex
	createSent,deleteSent bool
	ownedID int
}

func(t *lifecycleTransport)RoundTrip(req *http.Request)(*http.Response,error){
	t.mu.Lock()
	allowed:=t.permits(req)
	t.mu.Unlock()
	if !allowed{return nil,errors.New("lifecycle transport denied request")}
	return t.base.next.RoundTrip(req)
}

func(t *lifecycleTransport)permits(req *http.Request)bool{
	if t.base.permits(req){return true}
	u:=req.URL
	if u==nil || u.Scheme!="https" || u.User!=nil || u.Port()!="" || u.Fragment!="" || u.RawPath!="" || !validLifecycleQuery(u) || !strings.HasSuffix(strings.ToLower(u.Hostname()),".actions.githubusercontent.com"){return false}
	if req.Method==http.MethodPost && strings.HasSuffix(u.Path,setSuffix) && !t.createSent {
		t.createSent=true
		return true
	}
	if t.ownedID<=0 || !strings.HasSuffix(u.Path,fmt.Sprintf("%s/%d",setSuffix,t.ownedID)){return false}
	if req.Method==http.MethodGet{return true}
	if req.Method==http.MethodDelete && !t.deleteSent {
		t.deleteSent=true
		return true
	}
	return false
}

// The pinned SDK adds api-version to every Actions service request.
func validLifecycleQuery(u *url.URL) bool {
	q,err:=url.ParseQuery(u.RawQuery)
	return err==nil && len(q)==1 && len(q["api-version"])==1 && q.Get("api-version")=="6.0-preview"
}

func(t *lifecycleTransport)setID(id int){
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ownedID=id
}

func matchesSet(s *scaleset.RunnerScaleSet,name string,id int)bool{
	return s!=nil && id>0 && s.ID==id && s.Name==name && s.RunnerGroupID==1
}

func emptySet(s *scaleset.RunnerScaleSet)bool{
	return s!=nil && s.Statistics!=nil && *s.Statistics==(scaleset.RunnerScaleSetStatistic{})
}

func exerciseLifecycle(ctx context.Context,c lifecycleClient,name string,authorizeID func(int),recheckScope func(context.Context)error)(lifecycleEvidence,error){
	return exerciseLifecycleWithHook(ctx,c,name,authorizeID,recheckScope,nil)
}

func exerciseLifecycleWithHook(ctx context.Context,c lifecycleClient,name string,authorizeID func(int),recheckScope func(context.Context)error,beforeDelete func(context.Context,int)error)(lifecycleEvidence,error){
	return exerciseLifecycleWithOptions(ctx,c,name,authorizeID,recheckScope,beforeDelete,false)
}

func exerciseLifecycleWithOptions(ctx context.Context,c lifecycleClient,name string,authorizeID func(int),recheckScope func(context.Context)error,beforeDelete func(context.Context,int)error,disableUpdate bool)(lifecycleEvidence,error){
	e:=lifecycleEvidence{Name:name}
	list,err:=c.ListRunnerScaleSets(ctx,1)
	if err!=nil{return e,errors.New("initial scale-set list failed")}
	for _,s:=range list{if strings.EqualFold(s.Name,name){return e,errors.New("scale-set name collision; no mutation attempted")}}
	if err:=recheckScope(ctx);err!=nil{return e,errors.New("scope changed before create")}
	created,err:=c.CreateRunnerScaleSet(ctx,&scaleset.RunnerScaleSet{Name:name,RunnerGroupID:1,RunnerSetting:scaleset.RunnerSetting{DisableUpdate:disableUpdate},Labels:[]scaleset.Label{{Name:name,Type:"System"}}})
	if err!=nil{return e,errors.New("create API failed; inspect named set manually; no automatic deletion")}
	if created==nil || !matchesSet(created,name,created.ID){return e,errors.New("create response identity mismatched; inspect named set manually; no automatic deletion")}
	e.ID=created.ID
	e.Created=true
	// Non-secret identity is emitted immediately for manual recovery if interrupted.
	fmt.Fprintf(os.Stderr,"P00 lifecycle created name=%s id=%d\n",name,e.ID)
	authorizeID(e.ID)
	if err:=recheckScope(ctx);err!=nil{return e,errors.New("scope changed; retain set for review")}
	current,err:=c.GetRunnerScaleSetByID(ctx,e.ID)
	if err!=nil || !matchesSet(current,name,e.ID) || !emptySet(current){return e,errors.New("identity or zero statistics not verified; retain set for review")}
	if disableUpdate && !current.RunnerSetting.DisableUpdate{return e,errors.New("runner auto-update disabled state not confirmed; retain set")}
	e.EmptyVerified=true
	if beforeDelete!=nil {
		if err:=beforeDelete(ctx,e.ID);err!=nil{return e,err}
		if err:=recheckScope(ctx);err!=nil{return e,errors.New("scope changed after session; retain set")}
		current,err:=c.GetRunnerScaleSetByID(ctx,e.ID)
		if err!=nil || !matchesSet(current,name,e.ID) || !emptySet(current){return e,errors.New("post-session empty state not verified; retain set")}
	}
	if err:=c.DeleteRunnerScaleSet(ctx,e.ID);err!=nil{return e,errors.New("delete outcome unknown; inspect named set manually; do not retry blindly")}
	e.Deleted=true
	list,err=c.ListRunnerScaleSets(ctx,1)
	if err!=nil{return e,errors.New("delete accepted but absence not verified")}
	for _,s:=range list{if s.ID==e.ID || strings.EqualFold(s.Name,name){return e,errors.New("set still present; inspect manually")}}
	e.AbsentAfterDelete=true
	return e,nil
}

func runLocalLifecycle(ctx context.Context,appID,key string)error{
	var nonce [12]byte
	if _,err:=rand.Read(nonce[:]);err!=nil{return errors.New("cannot generate unique name")}
	name:="ci-fleet-p00-empty-"+hex.EncodeToString(nonce[:])
	fmt.Fprintln(os.Stderr,"P00 lifecycle planned name="+name)
	var e lifecycleEvidence
	var stepErr error
	_,err:=poc.WithSandboxAppWriteToken(ctx,appID,key,true,func(token string)error{
		transport:=http.DefaultTransport.(*http.Transport).Clone()
		defer transport.CloseIdleConnections()
		gate:=&lifecycleTransport{base:smokeTransport{repo:poc.AppSandboxName,next:transport}}
		h:=&http.Client{Transport:gate,Timeout:20*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
		c,err:=scaleset.NewClientWithPersonalAccessToken(scaleset.NewClientWithPersonalAccessTokenConfig{GitHubConfigURL:"https://github.com/"+poc.AppSandboxName,PersonalAccessToken:token},scaleset.WithHTTPClient(h),scaleset.WithRetry(scaleset.RetryConfig{}),scaleset.WithLogger(slog.New(slog.DiscardHandler)))
		if err!=nil{return errors.New("SDK client setup failed")}
		e,stepErr=exerciseLifecycle(ctx,c,name,gate.setID,func(ctx context.Context)error{
			_,err:=poc.CheckSandbox(ctx,poc.AppSandboxName,token)
			return err
		})
		return stepErr
	})
	if stepErr!=nil{return stepErr}
	if err!=nil{return err}
	return json.NewEncoder(os.Stdout).Encode(e)
}
