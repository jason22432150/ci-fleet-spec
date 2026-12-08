package service

import (
	"strings"
	"sync"
	"testing"
)

func lifecycleFixture(t *testing.T)*OfflineServiceLifecycle{
	t.Helper()
	r,err:=NewOfflineServiceLifecycle(installTestID,syntheticInstallPreviewInput().Pins)
	if err!=nil{t.Fatal(err)}
	return r
}

func lifecycleEvidence(role Role,event ServiceEvent)ServiceProcessEvidence{
	id,pin,pid:=strings.Repeat("b",64),testPathDigest,uint32(1234)
	if role==AgentRole{id,pin,pid=strings.Repeat("c",64),strings.Repeat("a",64),1235}
	e:=ServiceProcessEvidence{Role:role,InstanceID:id,PID:pid,ExecutableSHA256:pin,Event:event,IdentityConsistent:true}
	if event==ServiceObserveNormalExit{e.ExitCodeKnown=true;e.AbsenceObserved=true}
	return e
}

func assertLifecycle(t *testing.T,s ServiceLifecycleStatus,revision uint64,controller,agent ServicePhase){
	t.Helper()
	want:=ServiceLifecycleStatus{ReviewID:installTestID,Revision:revision,
		Controller:ServiceRoleStatus{ControllerRole,controller},Agent:ServiceRoleStatus{AgentRole,agent}}
	if s!=want{t.Fatal("unexpected lifecycle or authority",s)}
}

func TestOfflineServiceLifecycleIndependentRoles(t *testing.T){
	r:=lifecycleFixture(t)
	assertLifecycle(t,r.Snapshot(),1,ServiceUnobserved,ServiceUnobserved)
	for _,step:=range []struct{role Role;event ServiceEvent;controller,agent ServicePhase}{
		{ControllerRole,ServiceObserveWaiting,ServiceWaiting,ServiceUnobserved},
		{AgentRole,ServiceObserveWaiting,ServiceWaiting,ServiceWaiting},
		{ControllerRole,ServiceObserveStop,ServiceStopping,ServiceWaiting},
		{ControllerRole,ServiceObserveNormalExit,ServiceExited,ServiceWaiting},
		{AgentRole,ServiceObserveStop,ServiceExited,ServiceStopping},
		{AgentRole,ServiceObserveNormalExit,ServiceExited,ServiceExited},
	}{
		rev:=r.Snapshot().Revision
		got,err:=r.Observe(installTestID,rev,lifecycleEvidence(step.role,step.event))
		if err!=nil{t.Fatal(err)}
		assertLifecycle(t,got,rev+1,step.controller,step.agent)
	}
	if _,err:=r.Observe(installTestID,7,lifecycleEvidence(ControllerRole,ServiceObserveWaiting));err!=ErrLifecycleReview{t.Fatal("restart accepted")}
	assertLifecycle(t,r.Snapshot(),7,ServiceExited,ServiceExited)
}

func TestOfflineServiceLifecycleDenials(t *testing.T){
	for _,tc:=range []struct{name string;event ServiceEvent;mutate func(*ServiceProcessEvidence)}{
		{"wrong pin",ServiceObserveWaiting,func(e *ServiceProcessEvidence){e.ExecutableSHA256=strings.Repeat("a",64)}},
		{"root pid",ServiceObserveWaiting,func(e *ServiceProcessEvidence){e.PID=1}},
		{"invalid instance",ServiceObserveWaiting,func(e *ServiceProcessEvidence){e.InstanceID=""}},
		{"unknown identity",ServiceObserveWaiting,func(e *ServiceProcessEvidence){e.IdentityConsistent=false}},
		{"exit before start",ServiceObserveNormalExit,func(e *ServiceProcessEvidence){}},
		{"stop before start",ServiceObserveStop,func(e *ServiceProcessEvidence){}},
		{"contradictory absence",ServiceObserveWaiting,func(e *ServiceProcessEvidence){e.AbsenceObserved=true}},
		{"exit code on waiting",ServiceObserveWaiting,func(e *ServiceProcessEvidence){e.ExitCodeKnown=true}},
		{"unknown event","unexpected",func(e *ServiceProcessEvidence){}},
		{"explicit failure",ServiceObserveFailure,func(e *ServiceProcessEvidence){}},
	}{
		t.Run(tc.name,func(t *testing.T){
			r:=lifecycleFixture(t)
			e:=lifecycleEvidence(ControllerRole,tc.event);tc.mutate(&e)
			got,err:=r.Observe(installTestID,1,e)
			if err!=ErrLifecycleReview||got!=(ServiceLifecycleStatus{}){t.Fatal("unsafe observation accepted")}
			assertLifecycle(t,r.Snapshot(),2,ServiceHeld,ServiceUnobserved)
			if _,err:=r.Observe(installTestID,2,lifecycleEvidence(ControllerRole,ServiceObserveWaiting));err!=ErrLifecycleReview{t.Fatal("held resumed")}
			got,err=r.Observe(installTestID,2,lifecycleEvidence(AgentRole,ServiceObserveWaiting))
			if err!=nil{t.Fatal(err)}
			assertLifecycle(t,got,3,ServiceHeld,ServiceWaiting)
		})
	}
}

func TestOfflineServiceLifecycleExitAndReuse(t *testing.T){
	for _,name:=range []string{"peer pid","peer instance","changed pid","changed instance","nonzero exit","unknown exit","absence missing","exit before stop"}{
		t.Run(name,func(t *testing.T){
			r:=lifecycleFixture(t)
			if _,err:=r.Observe(installTestID,1,lifecycleEvidence(ControllerRole,ServiceObserveWaiting));err!=nil{t.Fatal(err)}
			if name=="peer pid"||name=="peer instance"{
				e:=lifecycleEvidence(AgentRole,ServiceObserveWaiting)
				c:=lifecycleEvidence(ControllerRole,ServiceObserveWaiting)
				if name=="peer pid"{e.PID=c.PID}else{e.InstanceID=c.InstanceID}
				if _,err:=r.Observe(installTestID,2,e);err!=ErrLifecycleReview{t.Fatal("peer reuse accepted")}
				assertLifecycle(t,r.Snapshot(),3,ServiceWaiting,ServiceHeld)
				return
			}
			if name=="exit before stop"{
				if _,err:=r.Observe(installTestID,2,lifecycleEvidence(ControllerRole,ServiceObserveNormalExit));err!=ErrLifecycleReview{t.Fatal("unexpected exit accepted")}
				assertLifecycle(t,r.Snapshot(),3,ServiceHeld,ServiceUnobserved)
				return
			}
			if _,err:=r.Observe(installTestID,2,lifecycleEvidence(ControllerRole,ServiceObserveStop));err!=nil{t.Fatal(err)}
			e:=lifecycleEvidence(ControllerRole,ServiceObserveNormalExit)
			switch name{
			case "changed pid":e.PID++
			case "changed instance":e.InstanceID=strings.Repeat("d",64)
			case "nonzero exit":e.ExitCode=1
			case "unknown exit":e.ExitCodeKnown=false
			case "absence missing":e.AbsenceObserved=false
			}
			if _,err:=r.Observe(installTestID,3,e);err!=ErrLifecycleReview{t.Fatal("unsafe exit accepted")}
			assertLifecycle(t,r.Snapshot(),4,ServiceHeld,ServiceUnobserved)
		})
	}
}

func TestOfflineServiceLifecycleConcurrentRevision(t *testing.T){
	r:=lifecycleFixture(t)
	if _,err:=r.Observe(testPathDigest,1,lifecycleEvidence(ControllerRole,ServiceObserveWaiting));err!=ErrLifecycleReview{t.Fatal("wrong review accepted")}
	assertLifecycle(t,r.Snapshot(),1,ServiceUnobserved,ServiceUnobserved)
	var wg sync.WaitGroup
	results:=make(chan error,16)
	for i:=0;i<16;i++{
		wg.Add(1)
		go func(){defer wg.Done();_,err:=r.Observe(installTestID,1,lifecycleEvidence(ControllerRole,ServiceObserveWaiting));results<-err}()
	}
	wg.Wait();close(results)
	success:=0
	for err:=range results{if err==nil{success++}else if err!=ErrLifecycleReview{t.Fatal(err)}}
	if success!=1{t.Fatal("unexpected successful transitions",success)}
	assertLifecycle(t,r.Snapshot(),2,ServiceWaiting,ServiceUnobserved)
}
