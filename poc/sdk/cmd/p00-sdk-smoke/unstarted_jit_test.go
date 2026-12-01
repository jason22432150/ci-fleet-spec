package main

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/actions/scaleset"
)

type fakeJIT struct{
	fakeLifecycle
	runner *scaleset.RunnerReference
	generateErr,removeErr,wrongIdentity,collision bool
	generated,removed int
}
func(f *fakeJIT)GenerateJitRunnerConfig(_ context.Context,s *scaleset.RunnerScaleSetJitRunnerSetting,id int)(*scaleset.RunnerScaleSetJitRunnerConfig,error){
	f.generated++
	if f.generateErr{return nil,errors.New("unknown")}
	f.runner=&scaleset.RunnerReference{ID:19,Name:s.Name,RunnerScaleSetID:id}
	return &scaleset.RunnerScaleSetJitRunnerConfig{Runner:f.runner,EncodedJITConfig:"not-a-real-secret"},nil
}
func(f *fakeJIT)GetRunner(context.Context,int)(*scaleset.RunnerReference,error){
	if f.wrongIdentity{return &scaleset.RunnerReference{ID:20},nil}
	return f.runner,nil
}
func(f *fakeJIT)GetRunnerByName(context.Context,string)(*scaleset.RunnerReference,error){
	if f.collision{return &scaleset.RunnerReference{ID:88},nil}
	return f.runner,nil
}
func(f *fakeJIT)RemoveRunner(context.Context,int64)error{
	f.removed++
	if f.removeErr{return errors.New("unknown")}
	f.runner=nil
	return nil
}

func TestUnstartedJIT(t *testing.T){
	for _,tc:=range []struct{name string;f fakeJIT;status string;busy,missingBusy bool;want bool;removes int}{
		{"success",fakeJIT{},"offline",false,false,true,1},
		{"collision",fakeJIT{collision:true},"offline",false,false,false,0},
		{"generate ambiguous",fakeJIT{generateErr:true},"offline",false,false,false,0},
		{"identity mismatch",fakeJIT{wrongIdentity:true},"offline",false,false,false,0},
		{"online",fakeJIT{},"online",false,false,false,0},
		{"busy",fakeJIT{},"offline",true,false,false,0},
		{"unknown busy",fakeJIT{},"offline",false,true,false,0},
		{"remove ambiguous",fakeJIT{removeErr:true},"offline",false,false,false,1},
	}{
		t.Run(tc.name,func(t *testing.T){
			f:=&tc.f
			f.set=&scaleset.RunnerScaleSet{ID:42,Name:"test-set",RunnerGroupID:1,Statistics:&scaleset.RunnerScaleSetStatistic{}}
			var e jitEvidence
			err:=exerciseUnstartedJIT(context.Background(),f,"test-set","test-runner",42,func(int){},func(context.Context)error{return nil},func(context.Context,int)(restRunnerState,error){
				s:=restRunnerState{ID:19,Name:"test-runner",Status:tc.status,Busy:&tc.busy}
				if tc.missingBusy{s.Busy=nil}
				return s,nil
			},&e)
			if (err==nil)!=tc.want || e.RunnerAbsent!=tc.want || f.removed!=tc.removes{t.Fatal("unexpected JIT outcome")}
		})
	}
}
func TestJITTransport(t *testing.T){
	g:=&jitTransport{lifecycleTransport:&lifecycleTransport{base:smokeTransport{repo:"jason22432150/ci-fleet-sandbox"}},name:"test-runner"}
	base:="https://test.actions.githubusercontent.com"
	q:="?api-version=6.0-preview"
	check:=func(method,path string,want bool){
		req,err:=http.NewRequest(method,base+path,nil)
		if err!=nil || g.permitsJIT(req)!=want{t.Fatalf("unexpected permission %s %s",method,path)}
	}
	check("POST",setSuffix+"/42/generatejitconfig"+q,false)
	g.setID(42)
	check("GET",runnerSuffix+q+"&agentName=test-runner",true)
	check("GET",runnerSuffix+q+"&agentName=other",false)
	check("POST",setSuffix+"/43/generatejitconfig"+q,false)
	check("POST",setSuffix+"/42/generatejitconfig"+q,true)
	check("POST",setSuffix+"/42/generatejitconfig"+q,false)
	check("DELETE",runnerSuffix+"/19"+q,false)
	g.authorizeRunner(19)
	check("DELETE",runnerSuffix+"/20"+q,false)
	check("GET",runnerSuffix+"/19"+q,true)
	check("POST",setSuffix+"/42/sessions"+q,false)
	check("POST",setSuffix+"/42/acquirejobs"+q,false)
	check("DELETE",runnerSuffix+"/19"+q,true)
	check("DELETE",runnerSuffix+"/19"+q,false)
}
func TestJITSetStats(t *testing.T){
	s:=&scaleset.RunnerScaleSet{ID:42,Name:"test-set",RunnerGroupID:1,Statistics:&scaleset.RunnerScaleSetStatistic{TotalRegisteredRunners:1}}
	if !noJITJobs(s,"test-set",42){t.Fatal("single unstarted runner denied")}
	s.Statistics.TotalAssignedJobs=1
	if noJITJobs(s,"test-set",42){t.Fatal("assigned job accepted")}
	s.Statistics=nil
	if noJITJobs(s,"test-set",42){t.Fatal("unknown state accepted")}
}
