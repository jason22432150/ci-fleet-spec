package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/actions/scaleset"
	"github.com/jason22432150/ci-fleet-spec/internal/poc"
)

var inspectNamePattern=regexp.MustCompile(`^ci-fleet-p00-empty-[0-9a-f]{24}$`)

type inspectEvidence struct {
	Name string `json:"name"`
	Found bool `json:"found"`
	ID int `json:"id,omitempty"`
	GroupID int `json:"group_id,omitempty"`
	StatisticsPresent bool `json:"statistics_present"`
	StatisticsZero bool `json:"statistics_zero"`
	Statistics *scaleset.RunnerScaleSetStatistic `json:"statistics,omitempty"`
	Runner *restRunnerState `json:"runner,omitempty"`
	RunnerQueryError string `json:"runner_query_error,omitempty"`
}

func inspectListed(name string, sets []scaleset.RunnerScaleSet)(inspectEvidence,error){
	out:=inspectEvidence{Name:name}
	if !inspectNamePattern.MatchString(name){return out,errors.New("invalid P00 set name")}
	for _,set:=range sets{
		if !strings.EqualFold(set.Name,name){continue}
		if out.Found || set.ID<=0{return out,errors.New("ambiguous set identity")}
		out.Found=true
		out.ID=set.ID
		out.GroupID=set.RunnerGroupID
		out.StatisticsPresent=set.Statistics!=nil
		out.StatisticsZero=emptySet(&set)
		if set.Statistics!=nil{v:=*set.Statistics;out.Statistics=&v}
	}
	return out,nil
}

func runLocalInspect(ctx context.Context,appID,key,name string,runnerID int)error{
	if !inspectNamePattern.MatchString(name){return errors.New("invalid P00 set name")}
	var out inspectEvidence
	var probeErr error
	_,err:=poc.WithSandboxAppWriteToken(ctx,appID,key,true,func(token string)error{
		transport:=http.DefaultTransport.(*http.Transport).Clone()
		defer transport.CloseIdleConnections()
		h:=&http.Client{Transport:smokeTransport{repo:poc.AppSandboxName,next:transport},Timeout:20*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
		c,err:=scaleset.NewClientWithPersonalAccessToken(scaleset.NewClientWithPersonalAccessTokenConfig{GitHubConfigURL:"https://github.com/"+poc.AppSandboxName,PersonalAccessToken:token},scaleset.WithHTTPClient(h),scaleset.WithRetry(scaleset.RetryConfig{}),scaleset.WithLogger(slog.New(slog.DiscardHandler)))
		if err!=nil{return errors.New("SDK client setup failed")}
		sets,err:=c.ListRunnerScaleSets(ctx,1)
		if err!=nil{return errors.New("scale-set list failed")}
		out,probeErr=inspectListed(name,sets)
		if probeErr!=nil || runnerID==0{return probeErr}
		if !out.Found || out.GroupID!=1{return errors.New("runner inspection requires matching set in group 1")}
		rest:=&http.Client{Transport:transport,Timeout:15*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
		state,err:=restRunner(ctx,rest,token,runnerID)
		if err!=nil{out.RunnerQueryError=err.Error();return nil}
		expected:="fleet-p00-jit-"+strings.TrimPrefix(name,"ci-fleet-p00-empty-")
		if state.ID!=runnerID || state.Name!=expected{return errors.New("runner inspection identity mismatch")}
		if state.Status!="offline" && state.Status!="online"{return errors.New("runner inspection status unknown")}
		out.Runner=&state
		return nil
	})
	if probeErr!=nil{return probeErr}
	if err!=nil{return err}
	return json.NewEncoder(os.Stdout).Encode(out)
}
