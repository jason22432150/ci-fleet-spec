package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/actions/scaleset"
	"github.com/google/uuid"
)

// Queue credentials and URL remain in process memory. Never log these fields.
type pollPermission struct {
	queue,token string
	sent bool
}

func newPollPermission(s scaleset.RunnerScaleSetSession)(*pollPermission,error){
	u,err:=url.Parse(s.MessageQueueURL)
	if err!=nil || u==nil || u.Scheme!="https" || u.User!=nil || u.Port()!="" || u.Fragment!="" || u.RawPath!="" || u.Opaque!="" || !strings.HasPrefix(u.Path,"/") || !strings.HasSuffix(strings.ToLower(u.Hostname()),".actions.githubusercontent.com") || s.MessageQueueAccessToken=="" {
		return nil,errors.New("session queue endpoint not approved; retain set")
	}
	return &pollPermission{queue:u.String(),token:s.MessageQueueAccessToken},nil
}

func(p *pollPermission)matchesURL(req *http.Request)bool{
	return req!=nil && req.URL!=nil && req.URL.String()==p.queue
}

func(p *pollPermission)permits(req *http.Request)bool{
	if !p.matchesURL(req) || p.sent || req.Method!=http.MethodGet || req.Header.Get(scaleset.HeaderScaleSetMaxCapacity)!="0" || req.Header.Get("Authorization")!="Bearer "+p.token{return false}
	p.sent=true
	return true
}

func(t *sessionTransport)authorizePoll(s scaleset.RunnerScaleSetSession)error{
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sessionID==uuid.Nil || t.sessionID!=s.SessionID || t.poll!=nil || t.ownedID<=0 || s.RunnerScaleSet==nil || s.RunnerScaleSet.ID!=t.ownedID {
		return errors.New("session poll identity not verified; retain set")
	}
	p,err:=newPollPermission(s)
	if err!=nil{return err}
	t.poll=p
	return nil
}

type pollHandle interface {
	GetMessage(context.Context,int,int)(*scaleset.RunnerScaleSetMessage,error)
}

func exerciseZeroPoll(ctx context.Context,h pollHandle,e *sessionEvidence)error{
	msg,err:=h.GetMessage(ctx,0,0)
	if err!=nil{return errors.New("zero-capacity poll failed; retain set for review")}
	e.PollCompleted=true
	if msg==nil{
		e.PollEmpty=true
		e.PollOutcome="no_message"
		return nil
	}
	// An unexpected or incomplete message must not be acknowledged or acquired.
	if msg.Statistics==nil || *msg.Statistics!=(scaleset.RunnerScaleSetStatistic{}) || len(msg.JobAvailableMessages)!=0 || len(msg.JobAssignedMessages)!=0 || len(msg.JobStartedMessages)!=0 || len(msg.JobCompletedMessages)!=0 {
		return errors.New("poll returned non-empty or unknown job state; retain set for review")
	}
	e.PollEmpty=true
	e.PollOutcome="zero_statistics"
	return nil
}
