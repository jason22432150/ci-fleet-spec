package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"log/slog"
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
	},scaleset.WithHTTPClient(h),scaleset.WithRetry(scaleset.RetryConfig{}),scaleset.WithLogger(slog.New(slog.DiscardHandler)))
	if err!=nil{return out,errors.New("SDK client setup failed")}
	_,err=client.ListRunnerScaleSets(ctx,group)
	if err!=nil{return out,errors.New("SDK scale-set read failed; check scope, runner group, token permissions and approved service endpoint")}
	out.ScaleSetListRead=true
	return out,nil
}
func main(){
	repo:=flag.String("repo","","explicitly authorized private owner/repository")
	group:=flag.Int("runner-group-id",-1,"verified repository runner group ID")
	exchange:=flag.Bool("allow-token-exchange",false,"allow SDK credential exchange POSTs, no resource writes")
	recoverSecond:=flag.Bool("allow-recover-second-idle-incident",false,"explicitly approve recorded set 6 and runner 4 recovery after local stop confirmation")
	recoverFirst:=flag.Bool("allow-recover-first-idle-incident",false,"explicitly approve removal of recorded set 5 and runner 3 after local stop confirmation")
	localStopped:=flag.Bool("confirm-local-runner-stopped",false,"operator attests fresh process check and no restart or other sandbox operator")
	inspectRunner:=flag.Int("inspect-runner-id",0,"read-only exact runner status; requires inspect-set")
	inspect:=flag.String("inspect-set","","read-only exact name lookup of a P00 empty set")
	idle:=flag.String("allow-idle-native-jit","","explicit idle native JIT lifecycle; absolute staged helper path")
	jit:=flag.Bool("allow-unstarted-jit-lifecycle",false,"generate and remove one unstarted sandbox JIT runner; no jobs")
	poll:=flag.Bool("allow-zero-capacity-poll",false,"create an empty sandbox session, perform one zero-capacity poll, then close and clean up")
	session:=flag.Bool("allow-empty-session-lifecycle",false,"create and close one session on a new empty sandbox set; no polling or jobs")
	lifecycle:=flag.Bool("allow-empty-set-lifecycle",false,"create and remove one new empty sandbox scale set; no runners or jobs")
	appID:=flag.String("app-id","","GitHub App ID or Client ID (local PEM mode)")
	key:=flag.String("private-key","","local PEM path (local App mode)")
	flag.Parse()
	if *inspectRunner<0 || (*inspectRunner!=0 && *inspect==""){fmt.Fprintln(os.Stderr,"P00 inspect: runner ID requires inspect-set");os.Exit(1)}
	timeout:=time.Minute
	if *poll || *jit{timeout=4*time.Minute}
	if *idle!=""{timeout=6*time.Minute}
	if *recoverFirst || *recoverSecond{timeout=3*time.Minute}
	ctx,cancel:=context.WithTimeout(context.Background(),timeout)
	defer cancel()
	if *localStopped && !*recoverFirst && !*recoverSecond{fmt.Fprintln(os.Stderr,"P00 recovery: local attestation requires incident recovery mode");os.Exit(1)}
	if *recoverFirst || *recoverSecond {
		if (*recoverFirst && *recoverSecond) || !*localStopped || *inspect!="" || *inspectRunner!=0 || *idle!="" || *jit || *poll || *session || *lifecycle || *repo!=poc.AppSandboxName || *group!=1 || *appID=="" || *key=="" || !*exchange || flag.NArg()!=0 {fmt.Fprintln(os.Stderr,"P00 recovery: exact sandbox App mode and explicit local stop attestation required");os.Exit(1)}
		target:=firstResidual();if *recoverSecond{target=secondResidual()}
		if err:=runResidualRecoveryTarget(ctx,*appID,*key,target);err!=nil{fmt.Fprintln(os.Stderr,"P00 recovery:",err);os.Exit(1)}
		return
	}
	if *idle!="" {
		if *inspect!="" || *jit || *poll || *session || *lifecycle || *repo!=poc.AppSandboxName || *group!=1 || *appID=="" || *key=="" || !*exchange {
			fmt.Fprintln(os.Stderr,"P00 idle: explicit sandbox App mode required; other modes disabled");os.Exit(1)
		}
		if err:=runLocalIdleJIT(ctx,*appID,*key,*idle);err!=nil{fmt.Fprintln(os.Stderr,"P00 idle:",err);os.Exit(1)}
		return
	}
	if *inspect!="" {
		if *lifecycle || *session || *poll || *jit || *repo!=poc.AppSandboxName || *group!=1 || *appID=="" || *key=="" || !*exchange {
			fmt.Fprintln(os.Stderr,"P00 inspect: sandbox App mode and exchange approval required; lifecycle must be disabled")
			os.Exit(1)
		}
		if err:=runLocalInspect(ctx,*appID,*key,*inspect,*inspectRunner);err!=nil{fmt.Fprintln(os.Stderr,"P00 inspect:",err);os.Exit(1)}
		return
	}
	if *jit {
		if *poll || *session || *lifecycle || *repo!=poc.AppSandboxName || *group!=1 || *appID=="" || *key=="" || !*exchange {
			fmt.Fprintln(os.Stderr,"P00 JIT: sandbox App mode and explicit approval required; other modes disabled")
			os.Exit(1)
		}
		if err:=runLocalJIT(ctx,*appID,*key);err!=nil{fmt.Fprintln(os.Stderr,"P00 JIT:",err);os.Exit(1)}
		return
	}
	if *poll {
		if *session || *lifecycle || *repo!=poc.AppSandboxName || *group!=1 || *appID=="" || *key=="" || !*exchange {
			fmt.Fprintln(os.Stderr,"P00 poll: sandbox App mode and explicit poll approval required; other modes disabled")
			os.Exit(1)
		}
		if err:=runLocalSessionMode(ctx,*appID,*key,true);err!=nil{fmt.Fprintln(os.Stderr,"P00 poll:",err);os.Exit(1)}
		return
	}
	if *session {
		if *lifecycle || *repo!=poc.AppSandboxName || *group!=1 || *appID=="" || *key=="" || !*exchange {
			fmt.Fprintln(os.Stderr,"P00 session: sandbox App mode and explicit session approval required; other modes disabled")
			os.Exit(1)
		}
		if err:=runLocalSession(ctx,*appID,*key);err!=nil{fmt.Fprintln(os.Stderr,"P00 session:",err);os.Exit(1)}
		return
	}
	if *lifecycle {
		if *repo!=poc.AppSandboxName || *group!=1 || *appID=="" || *key=="" || !*exchange {
			fmt.Fprintln(os.Stderr,"P00 lifecycle: sandbox App mode and both explicit approvals required")
			os.Exit(1)
		}
		if err:=runLocalLifecycle(ctx,*appID,*key);err!=nil {fmt.Fprintln(os.Stderr,"P00 lifecycle:",err);os.Exit(1)}
		return
	}
	var out evidence
	var err error
	if *appID!="" || *key!="" {
		// Only the explicitly designated repository may use local App mode.
		if *repo!=poc.AppSandboxName || *group!=1 || *appID=="" || *key=="" || !*exchange {
			fmt.Fprintln(os.Stderr,"P00 SDK smoke: App mode requires authorized sandbox, default group 1 and explicit exchange approval")
			os.Exit(1)
		}
		_,err=poc.WithSandboxAppWriteToken(ctx,*appID,*key,*exchange,func(token string)error{
			var probeErr error
			out,probeErr=run(ctx,*repo,token,*group,*exchange)
			return probeErr
		})
	} else {
		out,err=run(ctx,*repo,os.Getenv("CI_FLEET_INSTALLATION_TOKEN"),*group,*exchange)
	}
	if err!=nil{fmt.Fprintln(os.Stderr,"P00 SDK smoke:",err);os.Exit(1)}
	if json.NewEncoder(os.Stdout).Encode(out)!=nil{os.Exit(1)}
}
