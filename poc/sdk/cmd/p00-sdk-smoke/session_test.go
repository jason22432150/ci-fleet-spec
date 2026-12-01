package main

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/actions/scaleset"
	"github.com/google/uuid"
)

type fakeSession struct{
	s scaleset.RunnerScaleSetSession
	closeErr bool
	closed int
}
func(f *fakeSession)Session()scaleset.RunnerScaleSetSession{return f.s}
func(f *fakeSession)Close(context.Context)error{f.closed++;if f.closeErr{return errors.New("unknown")};return nil}

func TestEmptySession(t *testing.T){
	for _,tc:=range []struct{name string;invalid,busy,unknown,closeErr bool;want bool;closes int}{
		{"success",false,false,false,false,true,1},
		{"identity",true,false,false,false,false,0},
		{"busy",false,true,false,false,false,0},
		{"unknown",false,false,true,false,false,0},
		{"close ambiguous",false,false,false,true,false,1},
	}{
		t.Run(tc.name,func(t *testing.T){
			s:=scaleset.RunnerScaleSetSession{SessionID:uuid.New(),OwnerName:"owner",RunnerScaleSet:&scaleset.RunnerScaleSet{ID:42,Name:"test-set",RunnerGroupID:1},Statistics:&scaleset.RunnerScaleSetStatistic{},MessageQueueURL:"https://example.invalid/queue",MessageQueueAccessToken:"fake"}
			if tc.invalid{s.OwnerName="other"}
			if tc.busy{s.Statistics.TotalAssignedJobs=1}
			if tc.unknown{s.Statistics=nil}
			f:=&fakeSession{s:s,closeErr:tc.closeErr}
			var out sessionEvidence
			err:=exerciseSession(context.Background(),f,"owner","test-set",42,func(id uuid.UUID){if id!=s.SessionID{t.Fatal("wrong session")}},&out)
			if (err==nil)!=tc.want || out.SessionClosed!=tc.want || f.closed!=tc.closes{t.Fatal("unexpected session outcome")}
		})
	}
}
func TestSessionHookFailureRetainsSet(t *testing.T){
	f:=&fakeLifecycle{}
	_,err:=exerciseLifecycleWithHook(context.Background(),f,"test-set",func(int){},func(context.Context)error{return nil},func(context.Context,int)error{return errors.New("session failed")})
	if err==nil || f.deletes!=0 || f.set==nil{t.Fatal("set not retained")}
}
func TestSessionTransport(t *testing.T){
	g:=&sessionTransport{lifecycleTransport:&lifecycleTransport{base:smokeTransport{repo:"jason22432150/ci-fleet-sandbox"}}}
	base:="https://test.actions.githubusercontent.com"+setSuffix
	q:="?api-version=6.0-preview"
	id:=uuid.New()
	check:=func(method,path string,want bool){
		req,err:=http.NewRequest(method,base+path+q,nil)
		if err!=nil || g.permitsSession(req)!=want{t.Fatalf("unexpected permission for %s %s",method,path)}
	}
	check("POST","/42/sessions",false)
	g.setID(42)
	check("POST","/43/sessions",false)
	check("POST","/42/sessions",true)
	check("POST","/42/sessions",false)
	check("DELETE","/42/sessions/"+id.String(),false)
	g.authorizeSession(id)
	check("PATCH","/42/sessions/"+id.String(),false)
	check("POST","/42/acquirejobs",false)
	check("POST","/42/generatejitconfig",false)
	check("DELETE","/42/sessions/"+uuid.NewString(),false)
	check("DELETE","/42/sessions/"+id.String(),true)
	check("DELETE","/42/sessions/"+id.String(),false)
}
