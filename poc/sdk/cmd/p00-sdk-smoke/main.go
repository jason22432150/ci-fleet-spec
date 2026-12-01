package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/actions/scaleset"
	"github.com/jason22432150/ci-fleet-spec/internal/poc"
)

type evidence struct {
	Scope poc.SandboxEvidence `json:"scope"`
	ScaleSetListRead bool `json:"scale_set_list_read"`
}

// Exchange-only transport: permits the pinned SDK's two credential exchanges
// and its scale-set listing endpoint, never registration of an actual runner.
type smokeTransport struct {
	repo string
	next http.RoundTripper
}

func (t smokeTransport) permits(req *http.Request) bool {
	u:=req.URL
	if u==nil || u.Scheme!="https" || u.User!=nil || u.Port()!="" || u.Fragment!="" || u.RawPath!="" {return false}
	host:=strings.ToLower(u.Hostname())
	if host=="api.github.com" && req.Method==http.MethodPost && u.RawQuery=="" {
		return u.Path=="/repos/"+t.repo+"/actions/runners/registration-token" || u.Path=="/actions/runner-registration"
	}
	return req.Method==http.MethodGet && strings.HasSuffix(host,".actions.githubusercontent.com") &&
		strings.HasSuffix(u.Path,"/_apis/runtime/runnerscalesets") &&
		u.Query().Has("runnerGroupId")
}
func(t smokeTransport) RoundTrip(req *http.Request)(*http.Response,error){
	if !t.permits(req){return nil,errors.New("SDK smoke transport denied request")}
	return t.next.RoundTrip(req)
}

func run(ctx context.Context, repo, token string, group int, exchange bool)(evidence,error){
	if !exchange || group<0 {return evidence{},errors.New("explicit credential exchange approval and nonnegative runner group ID required")}
	scope,err:=poc.CheckSandbox(ctx,repo,token)
	if err!=nil{return evidence{},errors.New("private sandbox scope check failed")}
	out:=evidence{Scope:scope}
	transport:=http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	h:=&http.Client{
		Transport:smokeTransport{repo:repo,next:transport},
		Timeout:20*time.Second,
		CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse},
	}
	// v0.5.0 forwards the supplied bearer string to registration-token.
	// Reuse the exact scoped installation token already checked above; no PAT
	// or broader second credential. Live compatibility still needs validation.
	client,err:=scaleset.NewClientWithPersonalAccessToken(scaleset.NewClientWithPersonalAccessTokenConfig{
		GitHubConfigURL:"https://github.com/"+repo,
		PersonalAccessToken:token,
	},scaleset.WithHTTPClient(h),scaleset.WithRetry(scaleset.RetryConfig{}))
	if err!=nil{return out,errors.New("SDK client setup failed")}
	_,err=client.ListRunnerScaleSets(ctx,group)
	if err!=nil{return out,errors.New("SDK scale-set read failed; check scope, runner group, token permissions and approved service endpoint")}
	out.ScaleSetListRead=true
	return out,nil
}
func main(){
	repo:=flag.String("repo","","explicitly authorized private owner/repository")
	group:=flag.Int("runner-group-id",-1,"verified repository runner group ID")
	exchange:=flag.Bool("allow-token-exchange",false,"allow the two SDK credential exchange POSTs, no resource writes")
	flag.Parse()
	ctx,cancel:=context.WithTimeout(context.Background(),time.Minute)
	defer cancel()
	out,err:=run(ctx,*repo,os.Getenv("CI_FLEET_INSTALLATION_TOKEN"),*group,*exchange)
	if err!=nil{fmt.Fprintln(os.Stderr,"P00 SDK smoke:",err);os.Exit(1)}
	if json.NewEncoder(os.Stdout).Encode(out)!=nil{os.Exit(1)}
}
