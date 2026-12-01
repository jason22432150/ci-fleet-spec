//go:build darwin

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"syscall"

	"github.com/jason22432150/ci-fleet-spec/internal/poc"
)

var stageName=regexp.MustCompile(`^p00-runner\.[A-Za-z0-9]{8}$`)

func privateStage() (string,error){
	u,err:=user.Current()
	if err!=nil || u.Username!="cifleet" || u.HomeDir!="/Users/cifleet" || os.Getuid()==0 || os.Geteuid()!=os.Getuid(){return "",errors.New("dedicated unprivileged cifleet identity required")}
	exe,err:=os.Executable()
	if err!=nil{return "",errors.New("helper path unavailable")}
	stage:=filepath.Dir(exe)
	if filepath.Dir(stage)!="/Users/cifleet" || !stageName.MatchString(filepath.Base(stage)) || (filepath.Base(exe)!="p00-native-handoff" && filepath.Base(exe)!="p00-native-supervise" && filepath.Base(exe)!="p00-native-idle-v2"){return "",errors.New("helper must be staged in a new P00 runner directory")}
	canonical,err:=filepath.EvalSymlinks(exe)
	if err!=nil || canonical!=exe{return "",errors.New("helper symlink path denied")}
	info,err:=os.Lstat(stage)
	if err!=nil || !info.IsDir() || info.Mode().Perm()!=0700{return "",errors.New("private stage mode required")}
	st,ok:=info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid)!=os.Getuid(){return "",errors.New("stage owner mismatch")}
	info,err=os.Lstat(exe)
	if err!=nil || !info.Mode().IsRegular() || info.Mode().Perm()!=0700{return "",errors.New("private helper mode required")}
	st,ok=info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid)!=os.Getuid(){return "",errors.New("helper owner mismatch")}
	return exe,nil
}

func run()error{
	exe,err:=privateStage()
	if err!=nil{return err}
	if len(os.Args)!=2{return errors.New("select one synthetic probe mode")}
	switch os.Args[1]{
	case "-idle-prepare", "-idle-live", "-idle-protocol-probe":
		if filepath.Base(exe)!="p00-native-idle-v2"{return errors.New("idle mode requires separate staged helper")}
		if _,ok:=os.LookupEnv(poc.NativeHandoffKey);ok{return errors.New("unexpected inherited JIT environment")}
		if os.Args[1]=="-idle-prepare"{return prepareIdleRunner(exe)}
		if os.Args[1]=="-idle-protocol-probe"{return probeIdleProtocol()}
		return runIdleRunner(exe)

	case "-process-probe":
		if filepath.Base(exe)!="p00-native-supervise"{return errors.New("process probe requires separate staged helper")}
		if _,ok:=os.LookupEnv(poc.NativeHandoffKey);ok{return errors.New("unexpected inherited handoff environment")}
		input,err:=poc.ReadNativeHandoff(os.Stdin)
		if err!=nil || input!=poc.NativeProbeValue{return errors.New("synthetic probe value required")}
		return runProcessProbe(exe,input)
	case "-process-child":
		if filepath.Base(exe)!="p00-native-supervise"{return errors.New("process child requires separate staged helper")}
		return runProcessChild()
	case "-probe":
		if v,ok:=os.LookupEnv(poc.NativeHandoffKey);ok || v!=""{return errors.New("unexpected inherited handoff environment")}
		input,err:=poc.ReadNativeHandoff(os.Stdin)
		if err!=nil || input!=poc.NativeProbeValue{return errors.New("synthetic probe value required; live JIT not supported")}
		if err:=syscall.Exec(exe,[]string{exe,"-probe-child"},poc.NativeRunnerEnv(input));err!=nil{return errors.New("probe child exec failed")}
		return nil
	case "-probe-child":
		actual:=os.Environ()
		want:=poc.NativeRunnerEnv(poc.NativeProbeValue)
		sort.Strings(actual)
		sort.Strings(want)
		if len(actual)!=len(want){return errors.New("unexpected child environment")}
		for i:=range want{if actual[i]!=want[i]{return errors.New("child environment mismatch")}}
		// No credential or environment values in evidence.
		if err:=os.Unsetenv(poc.NativeHandoffKey);err!=nil{return errors.New("probe environment removal failed")}
		return json.NewEncoder(os.Stdout).Encode(struct{
			SyntheticHandoff bool `json:"synthetic_handoff"`
			MinimalEnvironment bool `json:"minimal_environment"`
			DedicatedIdentity bool `json:"dedicated_identity"`
			LiveJIT bool `json:"live_jit"`
		}{true,true,true,false})
	default:
		return errors.New("unsupported probe mode")
	}
}

func main(){
	if err:=run();err!=nil{fmt.Fprintln(os.Stderr,"P00 handoff:",err);os.Exit(1)}
}
