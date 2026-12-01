//go:build darwin

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

func TestNativeProcessFixture(t *testing.T){
	switch os.Getenv("P00_PROCESS_TEST"){
	case "ok":
		ch:=make(chan os.Signal,1)
		signal.Notify(ch,syscall.SIGTERM)
		fmt.Print(readyMarker)
		<-ch
		fmt.Print(stoppedMarker)
		os.Exit(0)
	case "bad":
		fmt.Print("BAD_READY\n")
		os.Exit(0)
	case "early":
		os.Exit(0)
	case "ignore":
		signal.Ignore(syscall.SIGTERM)
		fmt.Print(readyMarker)
		for {time.Sleep(time.Second)}
	case "noack":
		ch:=make(chan os.Signal,1)
		signal.Notify(ch,syscall.SIGTERM)
		fmt.Print(readyMarker)
		<-ch
		os.Exit(0)
	case "silent":
		for {time.Sleep(time.Second)}
	}
}

func TestNativeProcessSupervision(t *testing.T){
	exe,err:=os.Executable()
	if err!=nil{t.Fatal(err)}
	for _,tc:=range []struct{mode string;want bool;limit time.Duration}{
		{"ok",true,5*time.Second},
		{"bad",false,5*time.Second},
		{"early",false,5*time.Second},
		{"ignore",false,500*time.Millisecond},
		{"noack",false,5*time.Second},
		{"silent",false,5*time.Second},
	}{
		t.Run(tc.mode,func(t *testing.T){
			ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
			defer cancel()
			cmd:=exec.Command(exe,"-test.run=^TestNativeProcessFixture$")
			cmd.Env=[]string{"P00_PROCESS_TEST="+tc.mode}
			e,err:=superviseProbe(ctx,cmd,tc.limit)
			if (err==nil)!=tc.want || e.Graceful!=tc.want{t.Fatal("unexpected supervision outcome")}
			if tc.want && (!e.Started || !e.Ready || !e.StopSent || !e.Exited || e.LiveJIT){t.Fatal("incomplete success evidence")}
			if cmd.ProcessState==nil || !cmd.ProcessState.Exited() && tc.want{t.Fatal("child not reaped")}
		})
	}
}
