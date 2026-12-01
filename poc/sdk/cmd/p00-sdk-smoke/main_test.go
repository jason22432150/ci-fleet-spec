package main

import (
	"context"
	"net/http"
	"testing"
)

func TestExchangeTransport(t *testing.T){
	tr:=smokeTransport{repo:"owner/sandbox"}
	for _,tc:=range []struct{method,url string;want bool}{
		{"POST","https://api.github.com/repos/owner/sandbox/actions/runners/registration-token",true},
		{"POST","https://api.github.com/actions/runner-registration",true},
		{"GET","https://pipelines.actions.githubusercontent.com/tenant/_apis/runtime/runnerscalesets?runnerGroupId=0",true},
		{"POST","https://api.github.com/repos/other/sandbox/actions/runners/registration-token",false},
		{"POST","https://api.github.com/repos/owner/sandbox/actions/runners/generate-jitconfig",false},
		{"POST","https://pipelines.actions.githubusercontent.com/tenant/_apis/runtime/runnerscalesets",false},
		{"DELETE","https://pipelines.actions.githubusercontent.com/tenant/_apis/runtime/runnerscalesets/1",false},
		{"GET","https://evil.example/tenant/_apis/runtime/runnerscalesets?runnerGroupId=0",false},
		{"GET","http://pipelines.actions.githubusercontent.com/tenant/_apis/runtime/runnerscalesets?runnerGroupId=0",false},
		{"GET","https://pipelines.actions.githubusercontent.com.evil.example/tenant/_apis/runtime/runnerscalesets?runnerGroupId=0",false},
		{"POST","https://api.github.com/actions/runner-registration?unexpected=1",false},
	}{
		req,err:=http.NewRequest(tc.method,tc.url,nil)
		if err!=nil{t.Fatal(err)}
		if tr.permits(req)!=tc.want{t.Errorf("unexpected decision for %s %s",tc.method,tc.url)}
	}
}
func TestSmokeRequiresExplicitExchange(t *testing.T){
	if _,err:=run(context.Background(),"owner/sandbox","fake",0,false);err==nil{t.Fatal("missing approval accepted")}
	if _,err:=run(context.Background(),"owner/sandbox","fake",-1,true);err==nil{t.Fatal("unknown group accepted")}
	if _,err:=run(context.Background(),"jason22432150/ci-fleet-spec","fake",0,true);err==nil{t.Fatal("public development repo accepted")}
}
