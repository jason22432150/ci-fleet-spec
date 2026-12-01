package main

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/actions/scaleset"
	"github.com/google/uuid"
)

type fakePoll struct{
	msg *scaleset.RunnerScaleSetMessage
	err error
	calls int
	cursor,capacity int
}
func(f *fakePoll)GetMessage(_ context.Context,cursor,capacity int)(*scaleset.RunnerScaleSetMessage,error){
	f.calls++;f.cursor=cursor;f.capacity=capacity;return f.msg,f.err
}
func TestZeroPoll(t *testing.T){
	for _,tc:=range []struct{name string;msg *scaleset.RunnerScaleSetMessage;err error;want bool;outcome string}{
		{"no message",nil,nil,true,"no_message"},
		{"zero",&scaleset.RunnerScaleSetMessage{Statistics:&scaleset.RunnerScaleSetStatistic{}},nil,true,"zero_statistics"},
		{"unknown",&scaleset.RunnerScaleSetMessage{},nil,false,""},
		{"busy",&scaleset.RunnerScaleSetMessage{Statistics:&scaleset.RunnerScaleSetStatistic{TotalRunningJobs:1}},nil,false,""},
		{"job event",&scaleset.RunnerScaleSetMessage{Statistics:&scaleset.RunnerScaleSetStatistic{},JobAvailableMessages:[]*scaleset.JobAvailable{nil}},nil,false,""},
		{"failure",nil,errors.New("fake"),false,""},
	}{
		t.Run(tc.name,func(t *testing.T){
			h:=&fakePoll{msg:tc.msg,err:tc.err};var e sessionEvidence
			err:=exerciseZeroPoll(context.Background(),h,&e)
			if (err==nil)!=tc.want || e.PollEmpty!=tc.want || e.PollOutcome!=tc.outcome || h.calls!=1 || h.cursor!=0 || h.capacity!=0{t.Fatal("unexpected poll outcome")}
		})
	}
}
func TestZeroPollTransport(t *testing.T){
	g:=&sessionTransport{lifecycleTransport:&lifecycleTransport{base:smokeTransport{repo:"jason22432150/ci-fleet-sandbox"}}}
	g.setID(42)
	id:=uuid.New()
	g.authorizeSession(id)
	s:=scaleset.RunnerScaleSetSession{SessionID:id,RunnerScaleSet:&scaleset.RunnerScaleSet{ID:42},MessageQueueURL:"https://test.actions.githubusercontent.com/queue?api-version=6.0-preview",MessageQueueAccessToken:"fake"}
	if err:=g.authorizePoll(s);err!=nil{t.Fatal(err)}
	check:=func(method,u,capacity,token string,want bool){
		req,err:=http.NewRequest(method,u,nil)
		if err!=nil{t.Fatal(err)}
		req.Header.Set(scaleset.HeaderScaleSetMaxCapacity,capacity)
		req.Header.Set("Authorization","Bearer "+token)
		if g.permitsSession(req)!=want{t.Fatal("unexpected poll permission")}
	}
	check("GET",s.MessageQueueURL,"1","fake",false)
	check("GET",s.MessageQueueURL,"0","other",false)
	check("GET",s.MessageQueueURL+"&lastMessageId=1","0","fake",false)
	check("DELETE",s.MessageQueueURL,"0","fake",false)
	check("GET","https://other.actions.githubusercontent.com/queue","0","fake",false)
	check("GET",s.MessageQueueURL,"0","fake",true)
	check("GET",s.MessageQueueURL,"0","fake",false)
}
func TestPollURLRejected(t *testing.T){
	for _,u:=range []string{"http://test.actions.githubusercontent.com/queue","https://example.invalid/queue","https://test.actions.githubusercontent.com.evil.invalid/queue","https://user@test.actions.githubusercontent.com/queue","https://test.actions.githubusercontent.com:443/queue","https://test.actions.githubusercontent.com/queue#fragment"}{
		if _,err:=newPollPermission(scaleset.RunnerScaleSetSession{MessageQueueURL:u,MessageQueueAccessToken:"fake"});err==nil{t.Fatal("invalid queue accepted")}
	}
}
func TestPollFailureRetainsSession(t *testing.T){
	id:=uuid.New()
	f:=&fakeSession{s:scaleset.RunnerScaleSetSession{SessionID:id,OwnerName:"owner",RunnerScaleSet:&scaleset.RunnerScaleSet{ID:42,Name:"test-set",RunnerGroupID:1},Statistics:&scaleset.RunnerScaleSetStatistic{},MessageQueueURL:"https://test.actions.githubusercontent.com/queue",MessageQueueAccessToken:"fake"}}
	var e sessionEvidence
	err:=exerciseSessionWithHook(context.Background(),f,"owner","test-set",42,func(uuid.UUID){},&e,func(context.Context,scaleset.RunnerScaleSetSession)error{return errors.New("poll failed")})
	if err==nil || f.closed!=0 || e.SessionClosed{t.Fatal("uncertain session was closed")}
}
