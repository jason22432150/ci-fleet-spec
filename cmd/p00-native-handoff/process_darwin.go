//go:build darwin

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"syscall"
	"time"

	"github.com/jason22432150/ci-fleet-spec/internal/poc"
)

const readyMarker="P00_READY\n"
const stoppedMarker="P00_STOPPED\n"

type processEvidence struct {
	Started bool `json:"process_started"`
	Ready bool `json:"process_ready"`
	StopSent bool `json:"stop_signal_sent"`
	Exited bool `json:"process_exited"`
	Graceful bool `json:"graceful_stop"`
	LiveJIT bool `json:"live_jit"`
}

func runProcessChild()error{
	actual:=os.Environ()
	want:=poc.NativeRunnerEnv(poc.NativeProbeValue)
	sort.Strings(actual)
	sort.Strings(want)
	if len(actual)!=len(want){return errors.New("unexpected child environment")}
	for i:=range want{if actual[i]!=want[i]{return errors.New("child environment mismatch")}}
	if err:=os.Unsetenv(poc.NativeHandoffKey);err!=nil{return errors.New("child environment removal failed")}
	ch:=make(chan os.Signal,1)
	signal.Notify(ch,syscall.SIGTERM)
	defer signal.Stop(ch)
	if _,err:=io.WriteString(os.Stdout,readyMarker);err!=nil{return errors.New("readiness write failed")}
	<-ch
	if _,err:=io.WriteString(os.Stdout,stoppedMarker);err!=nil{return errors.New("stop confirmation write failed")}
	return nil
}

// Only the direct child started by this invocation is signalled. The
// synthetic child never spawns descendants. This is not a process-tree fence.
func superviseProbe(ctx context.Context,cmd *exec.Cmd,stopTimeout time.Duration)(processEvidence,error){
	var e processEvidence
	r,w,err:=os.Pipe()
	if err!=nil{return e,errors.New("probe pipe failed")}
	defer r.Close()
	defer w.Close()
	cmd.Stdout=w
	cmd.Stderr=io.Discard
	if err:=cmd.Start();err!=nil{return e,errors.New("probe process start failed")}
	e.Started=true
	_ = w.Close()
	// The child is reaped exactly once. Wait happens in this goroutine;
	// Process.Signal and Kill use the owned os.Process handle.
	done:=make(chan error,1)
	go func(){done<-cmd.Wait()}()
	reaped:=false
	defer func(){
		if !reaped{
			_ = cmd.Process.Kill()
			<-done
		}
	}()
	ready:=make(chan bool,1)
	go func(){
		b:=make([]byte,len(readyMarker))
		_,err:=io.ReadFull(r,b)
		ready<-err==nil && string(b)==readyMarker
	}()
	select{
	case <-ctx.Done():
		return e,errors.New("probe readiness timeout")
	case <-done:
		reaped=true
		return e,errors.New("probe exited before readiness")
	case ok:=<-ready:
		if !ok{return e,errors.New("probe readiness invalid")}
		e.Ready=true
	}
	if err:=cmd.Process.Signal(syscall.SIGTERM);err!=nil{return e,errors.New("probe stop signal failed")}
	e.StopSent=true
	stop:=time.NewTimer(stopTimeout)
	defer stop.Stop()
	select{
	case err:=<-done:
		reaped=true
		e.Exited=true
		if err!=nil{return e,errors.New("probe exited unsuccessfully")}
	case <-stop.C:
		return e,errors.New("probe graceful stop timeout; forced cleanup")
	case <-ctx.Done():
		return e,errors.New("probe context expired; forced cleanup")
	}
	// Only this synthetic direct child owns the pipe writer. Read the bounded
	// acknowledgement after Wait; no log contents are returned to the caller.
	b:=make([]byte,len(stoppedMarker))
	if _,err:=io.ReadFull(r,b);err!=nil || string(b)!=stoppedMarker{return e,errors.New("probe stop acknowledgment missing")}
	e.Graceful=true
	return e,nil
}

func runProcessProbe(exe,input string)error{
	ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second)
	defer cancel()
	cmd:=exec.Command(exe,"-process-child")
	cmd.Env=poc.NativeRunnerEnv(input)
	cmd.Dir="/Users/cifleet"
	e,err:=superviseProbe(ctx,cmd,5*time.Second)
	if err!=nil{return err}
	return json.NewEncoder(os.Stdout).Encode(e)
}
