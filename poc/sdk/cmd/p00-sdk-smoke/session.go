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
	"os"
	"strings"
	"time"

	"github.com/actions/scaleset"
	"github.com/google/uuid"
	"github.com/jason22432150/ci-fleet-spec/internal/poc"
)

const previousUnknownSet = "ci-fleet-p00-empty-cab3917b6c29694f9f944306"

type sessionEvidence struct {
	Lifecycle lifecycleEvidence `json:"lifecycle"`
	PriorAbsent bool `json:"prior_absent"`
	SessionCreated bool `json:"session_created"`
	SessionEmpty bool `json:"session_empty"`
	SessionClosed bool `json:"session_closed"`
	PollCompleted bool `json:"poll_completed,omitempty"`
	PollEmpty bool `json:"poll_empty,omitempty"`
	PollOutcome string `json:"poll_outcome,omitempty"`
}

// Only the newly created set may receive one session create and one exact
// session close. Polling is disabled unless explicitly authorized for the
// exact returned queue; acquisition, JIT, ack and refresh remain forbidden.
type sessionTransport struct {
	*lifecycleTransport
	sessionID uuid.UUID
	sessionCreateSent,sessionDeleteSent bool
	poll *pollPermission
}

func(t *sessionTransport)RoundTrip(req *http.Request)(*http.Response,error){
	t.mu.Lock()
	allowed:=t.permitsSession(req)
	t.mu.Unlock()
	if !allowed{return nil,errors.New("session transport denied request")}
	return t.base.next.RoundTrip(req)
}

func(t *sessionTransport)permitsSession(req *http.Request)bool{
	if t.poll!=nil && t.poll.matchesURL(req){return t.poll.permits(req)}
	if t.permits(req){return true}
	u:=req.URL
	if u==nil || u.Scheme!="https" || u.User!=nil || u.Port()!="" || u.Fragment!="" || u.RawPath!="" || !validLifecycleQuery(u) || !strings.HasSuffix(strings.ToLower(u.Hostname()),".actions.githubusercontent.com") || t.ownedID<=0{return false}
	path:=fmt.Sprintf("%s/%d/sessions",setSuffix,t.ownedID)
	if req.Method==http.MethodPost && strings.HasSuffix(u.Path,path) && !t.sessionCreateSent {
		t.sessionCreateSent=true
		return true
	}
	if req.Method==http.MethodDelete && t.sessionID!=uuid.Nil && !t.sessionDeleteSent && strings.HasSuffix(u.Path,path+"/"+t.sessionID.String()){
		t.sessionDeleteSent=true
		return true
	}
	return false
}

func(t *sessionTransport)authorizeSession(id uuid.UUID){
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sessionID=id
}

type sessionHandle interface {
	Session() scaleset.RunnerScaleSetSession
	Close(context.Context)error
}

func exerciseSession(ctx context.Context,h sessionHandle,owner,name string,id int,authorize func(uuid.UUID),e *sessionEvidence)error{
	return exerciseSessionWithHook(ctx,h,owner,name,id,authorize,e,nil)
}

func exerciseSessionWithHook(ctx context.Context,h sessionHandle,owner,name string,id int,authorize func(uuid.UUID),e *sessionEvidence,beforeClose func(context.Context,scaleset.RunnerScaleSetSession)error)error{
	if h==nil{return errors.New("session response missing; retain set")}
	s:=h.Session()
	if s.SessionID==uuid.Nil || s.OwnerName!=owner || !matchesSet(s.RunnerScaleSet,name,id) {
		return errors.New("session identity not verified; retain set for review")
	}
	e.SessionCreated=true
	// Never print the session object, queue URL, session ID or access token.
	if s.Statistics==nil || *s.Statistics!=(scaleset.RunnerScaleSetStatistic{}) || s.MessageQueueURL=="" || s.MessageQueueAccessToken=="" {
		return errors.New("session zero state or queue fields not verified; retain set for review")
	}
	e.SessionEmpty=true
	authorize(s.SessionID)
	if beforeClose!=nil {
		if err:=beforeClose(ctx,s);err!=nil{return err}
	}
	if err:=h.Close(ctx);err!=nil{return errors.New("session close unknown; retain set for review")}
	e.SessionClosed=true
	return nil
}

func runLocalSession(ctx context.Context,appID,key string)error{
	return runLocalSessionMode(ctx,appID,key,false)
}

func runLocalSessionMode(ctx context.Context,appID,key string,poll bool)error{
	var nonce [12]byte
	if _,err:=rand.Read(nonce[:]);err!=nil{return errors.New("cannot generate unique name")}
	name:="ci-fleet-p00-empty-"+hex.EncodeToString(nonce[:])
	owner:="ci-fleet-p00-"+hex.EncodeToString(nonce[:])
	fmt.Fprintln(os.Stderr,"P00 session planned name="+name)
	var out sessionEvidence
	var stepErr error
	_,err:=poc.WithSandboxAppWriteToken(ctx,appID,key,true,func(token string)error{
		transport:=http.DefaultTransport.(*http.Transport).Clone()
		defer transport.CloseIdleConnections()
		gate:=&sessionTransport{lifecycleTransport:&lifecycleTransport{base:smokeTransport{repo:poc.AppSandboxName,next:transport}}}
		h:=&http.Client{Transport:gate,Timeout:20*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
		c,err:=scaleset.NewClientWithPersonalAccessToken(scaleset.NewClientWithPersonalAccessTokenConfig{GitHubConfigURL:"https://github.com/"+poc.AppSandboxName,PersonalAccessToken:token},scaleset.WithHTTPClient(h),scaleset.WithRetry(scaleset.RetryConfig{}),scaleset.WithLogger(slog.New(slog.DiscardHandler)))
		if err!=nil{return errors.New("SDK client setup failed")}
		sets,err:=c.ListRunnerScaleSets(ctx,1)
		if err!=nil{return errors.New("prior set inspection failed")}
		prior,err:=inspectListed(previousUnknownSet,sets)
		if err!=nil || prior.Found {stepErr=errors.New("prior ambiguous set not confirmed absent; no new resources");return stepErr}
		out.PriorAbsent=true
		if poll && len(sets)!=0 {stepErr=errors.New("poll probe requires an empty sandbox scale-set list; no new resources");return stepErr}
		out.Lifecycle,stepErr=exerciseLifecycleWithHook(ctx,c,name,gate.setID,func(ctx context.Context)error{
			_,err:=poc.CheckSandbox(ctx,poc.AppSandboxName,token)
			return err
		},func(ctx context.Context,id int)error{
			session,err:=c.MessageSessionClient(ctx,id,owner)
			if err!=nil{return errors.New("session create outcome unknown; retain set for review")}
			if !poll{return exerciseSession(ctx,session,owner,name,id,gate.authorizeSession,&out)}
			return exerciseSessionWithHook(ctx,session,owner,name,id,gate.authorizeSession,&out,func(ctx context.Context,s scaleset.RunnerScaleSetSession)error{
				if err:=gate.authorizePoll(s);err!=nil{return err}
				return exerciseZeroPoll(ctx,session,&out)
			})
		})
		return stepErr
	})
	if stepErr!=nil{return stepErr}
	if err!=nil{return err}
	return json.NewEncoder(os.Stdout).Encode(out)
}
