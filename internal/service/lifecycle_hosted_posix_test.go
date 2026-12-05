//go:build darwin || linux

package service

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type hostedLifecycleChild struct {
	cmd *exec.Cmd
	lines chan string
	done chan error
	stderr bytes.Buffer
	evidence ServiceProcessEvidence
	reaped bool
}

func hostedProbeDigest(t *testing.T,path string)string{
	t.Helper()
	f,err:=os.Open(path)
	if err!=nil{t.Fatal(err)}
	defer f.Close()
	h:=sha256.New()
	n,err:=io.Copy(h,io.LimitReader(f,64<<20+1))
	if err!=nil||n==0||n>64<<20{t.Fatal("probe digest unavailable",err)}
	return fmt.Sprintf("%x",h.Sum(nil))
}

func startHostedLifecycleChild(t *testing.T,ctx context.Context,role Role,path,pin string)*hostedLifecycleChild{
	t.Helper()
	c:=&hostedLifecycleChild{cmd:exec.CommandContext(ctx,path),lines:make(chan string,4),done:make(chan error,1)}
	c.cmd.Env=[]string{"PATH=/usr/bin:/bin","CI=true","GITHUB_ACTIONS=true"}
	c.cmd.Stderr=&c.stderr
	// Own only the directly spawned child. No process-name or external PID lookup.
	stdout,err:=c.cmd.StdoutPipe()
	if err!=nil{t.Fatal(err)}
	if err:=c.cmd.Start();err!=nil{t.Fatal(err)}
	c.evidence=ServiceProcessEvidence{
		Role:role,InstanceID:fmt.Sprintf("%x",sha256.Sum256([]byte("hosted-instance-"+string(role)))),
		PID:uint32(c.cmd.Process.Pid),ExecutableSHA256:pin,IdentityConsistent:true,
	}
	// Read before Wait closes the pipe, bounded records and bounded total time.
	go func(){
		r:=bufio.NewReaderSize(stdout,1024)
		for i:=0;i<3;i++{
			line,err:=r.ReadSlice('\n')
			if err==io.EOF&&len(line)==0{break}
			if err!=nil{c.lines<-"";break}
			c.lines<-string(line)
		}
		close(c.lines)
		c.done<-c.cmd.Wait()
	}()
	t.Cleanup(func(){
		if !c.reaped{
			_ = c.cmd.Process.Kill()
			select{case <-c.done:c.reaped=true;case <-time.After(5*time.Second):t.Error("owned child cleanup timed out")}
		}
	})
	if c.line(t)!=WaitingRecord{t.Fatal("unexpected waiting record")}
	return c
}

func(c *hostedLifecycleChild)line(t *testing.T)string{
	t.Helper()
	select{
	case s,ok:=<-c.lines:if !ok{t.Fatal("unexpected EOF")};return s
	case <-time.After(5*time.Second):t.Fatal("probe record timeout")
	}
	return ""
}

func(c *hostedLifecycleChild)wait(t *testing.T)error{
	t.Helper()
	select{
	case err:=<-c.done:c.reaped=true;return err
	case <-time.After(5*time.Second):t.Fatal("probe exit timeout")
	}
	return nil
}

func(c *hostedLifecycleChild)requireEOF(t *testing.T){
	t.Helper()
	select{
	case _,ok:=<-c.lines:if ok{t.Fatal("extra lifecycle output")}
	case <-time.After(5*time.Second):t.Fatal("probe EOF timeout")
	}
	if c.stderr.Len()!=0{t.Fatal("unexpected probe stderr")}
}

// Explicit hosted-only integration step. No launchd/systemd, network,
// credentials, root, actual service binary or real Runner.
func TestHostedIndependentServiceProcessLifecycle(t *testing.T){
	if os.Getenv("CI")!="true"||os.Getenv("GITHUB_ACTIONS")!="true"||os.Getuid()==0{t.Skip("unprivileged hosted only")}
	root:=os.Getenv("CIFLEET_HOSTED_SERVICE_PAIR")
	if root==""{t.Skip("explicit hosted pair step only")}
	if !filepath.IsAbs(root)||filepath.Clean(root)!=root||!strings.HasPrefix(filepath.Base(root),"cifleet-service-pair."){t.Fatal("invalid fixture path")}
	ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second)
	defer cancel()
	paths:=map[Role]string{ControllerRole:filepath.Join(root,"controller"),AgentRole:filepath.Join(root,"agent")}
	pins:=[]InstallRolePin{{ControllerRole,hostedProbeDigest(t,paths[ControllerRole])},{AgentRole,hostedProbeDigest(t,paths[AgentRole])}}
	r,err:=NewOfflineServiceLifecycle(installTestID,pins)
	if err!=nil{t.Fatal(err)}
	controller:=startHostedLifecycleChild(t,ctx,ControllerRole,paths[ControllerRole],pins[0].SHA256)
	agent:=startHostedLifecycleChild(t,ctx,AgentRole,paths[AgentRole],pins[1].SHA256)
	observe:=func(c *hostedLifecycleChild,event ServiceEvent,exit bool,code int,absence bool){
		t.Helper()
		e:=c.evidence;e.Event=event;e.ExitCodeKnown=exit;e.ExitCode=code;e.AbsenceObserved=absence
		got,err:=r.Observe(installTestID,r.Snapshot().Revision,e)
		if event==ServiceObserveFailure{
			if err!=ErrLifecycleReview||got!=(ServiceLifecycleStatus{}){t.Fatal("failure not held")}
		}else if err!=nil{t.Fatal(err)}
	}
	observe(controller,ServiceObserveWaiting,false,0,false)
	observe(agent,ServiceObserveWaiting,false,0,false)
	assertLifecycle(t,r.Snapshot(),3,ServiceWaiting,ServiceWaiting)
	// Kill only our own Agent child, require actual SIGKILL wait status.
	if err:=agent.cmd.Process.Kill();err!=nil{t.Fatal(err)}
	err=agent.wait(t)
	exit,ok:=err.(*exec.ExitError)
	if !ok{t.Fatal("abnormal exit not observed",err)}
	ws,ok:=exit.Sys().(syscall.WaitStatus)
	if !ok||!ws.Signaled()||ws.Signal()!=syscall.SIGKILL{t.Fatal("wrong abnormal exit")}
	agent.requireEOF(t)
	observe(agent,ServiceObserveFailure,true,-1,true)
	assertLifecycle(t,r.Snapshot(),4,ServiceWaiting,ServiceHeld)
	// The Controller must still be able to process a normal stop.
	if err:=controller.cmd.Process.Signal(syscall.SIGTERM);err!=nil{t.Fatal(err)}
	observe(controller,ServiceObserveStop,false,0,false)
	if controller.line(t)!=StoppedRecord{t.Fatal("controller stop record unavailable")}
	if err:=controller.wait(t);err!=nil{t.Fatal("controller normal exit failed",err)}
	controller.requireEOF(t)
	observe(controller,ServiceObserveNormalExit,true,0,true)
	assertLifecycle(t,r.Snapshot(),6,ServiceExited,ServiceHeld)
	t.Log("PASS: owned Agent SIGKILL held; independent Controller SIGTERM exited zero")
}
