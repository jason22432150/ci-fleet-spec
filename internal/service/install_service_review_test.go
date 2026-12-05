package service

import (
	"sync"
	"testing"
)

func registrationReviewedTransaction(t *testing.T)*DarwinInstallTransaction{
	t.Helper()
	tx:=reviewedInstallTransaction(t)
	if _,err:=tx.ReviewDisabledRegistration(3,registrationFixture());err!=nil{t.Fatal(err)}
	return tx
}

func attachedServiceTransaction(t *testing.T)*DarwinInstallTransaction{
	t.Helper()
	tx:=registrationReviewedTransaction(t)
	out,err:=tx.BeginOfflineLifecycleReview(installTestID,4)
	if err!=nil{t.Fatal(err)}
	assertIntegratedReview(t,out,5,1,ServiceUnobserved,ServiceUnobserved)
	return tx
}

func assertIntegratedReview(t *testing.T,out InstallServiceReview,rev,lifeRev uint64,controller,agent ServicePhase){
	t.Helper()
	assertInstallStatus(t,out.Install,InstallPhaseLifecycleReview,rev)
	if !out.LifecycleAvailable{t.Fatal("offline review unavailable")}
	assertLifecycle(t,out.Lifecycle,lifeRev,controller,agent)
}

func TestInstallServiceReviewSequence(t *testing.T){
	tx:=newInstallTestTransaction(t)
	if _,err:=tx.BeginOfflineLifecycleReview(installTestID,1);err!=ErrInstallTransaction{t.Fatal("premature attach")}
	if _,err:=tx.ObserveOfflineLifecycle(installTestID,1,lifecycleEvidence(ControllerRole,ServiceObserveWaiting));err!=ErrInstallTransaction{t.Fatal("premature observation")}
	if out:=tx.ServiceReviewSnapshot();out.LifecycleAvailable||out.Lifecycle!=(ServiceLifecycleStatus{}){t.Fatal("unexpected lifecycle")}
	tx=attachedServiceTransaction(t)
	if _,err:=tx.BeginOfflineLifecycleReview(installTestID,5);err!=ErrInstallTransaction{t.Fatal("duplicate attach")}
	for _,step:=range []struct{role Role;event ServiceEvent;c,a ServicePhase}{
		{ControllerRole,ServiceObserveWaiting,ServiceWaiting,ServiceUnobserved},
		{AgentRole,ServiceObserveWaiting,ServiceWaiting,ServiceWaiting},
		{ControllerRole,ServiceObserveStop,ServiceStopping,ServiceWaiting},
		{ControllerRole,ServiceObserveNormalExit,ServiceExited,ServiceWaiting},
		{AgentRole,ServiceObserveStop,ServiceExited,ServiceStopping},
		{AgentRole,ServiceObserveNormalExit,ServiceExited,ServiceExited},
	}{
		rev:=tx.Snapshot().Revision
		out,err:=tx.ObserveOfflineLifecycle(installTestID,rev,lifecycleEvidence(step.role,step.event))
		if err!=nil{t.Fatal(err)}
		assertIntegratedReview(t,out,rev+1,rev-3,step.c,step.a)
	}
	assertIntegratedReview(t,tx.ServiceReviewSnapshot(),11,7,ServiceExited,ServiceExited)
	if _,err:=tx.ObserveOfflineLifecycle(installTestID,11,lifecycleEvidence(ControllerRole,ServiceObserveWaiting));err!=ErrInstallTransaction{t.Fatal("restart accepted")}
	assertIntegratedReview(t,tx.ServiceReviewSnapshot(),11,7,ServiceExited,ServiceExited)
}

func TestInstallServiceReviewFailureAndFence(t *testing.T){
	tx:=attachedServiceTransaction(t)
	e:=lifecycleEvidence(ControllerRole,ServiceObserveWaiting)
	e.ExecutableSHA256=testPathDigest
	out,err:=tx.ObserveOfflineLifecycle(installTestID,5,e)
	if err!=nil{t.Fatal(err)}
	assertIntegratedReview(t,out,6,2,ServiceWaiting,ServiceUnobserved)
	e=lifecycleEvidence(AgentRole,ServiceObserveWaiting)
	e.ExecutableSHA256=testPathDigest
	out,err=tx.ObserveOfflineLifecycle(installTestID,6,e)
	if err!=ErrInstallTransaction||out!=(InstallServiceReview{}){t.Fatal("wrong pin accepted")}
	assertIntegratedReview(t,tx.ServiceReviewSnapshot(),7,3,ServiceWaiting,ServiceHeld)
	if _,err:=tx.ObserveOfflineLifecycle(installTestID,6,lifecycleEvidence(ControllerRole,ServiceObserveStop));err!=ErrInstallTransaction{t.Fatal("stale revision accepted")}
	if _,err:=tx.ObserveOfflineLifecycle(testPathDigest,7,lifecycleEvidence(ControllerRole,ServiceObserveStop));err!=ErrInstallTransaction{t.Fatal("wrong ID accepted")}
	if _,err:=tx.ObserveOfflineLifecycle(installTestID,7,lifecycleEvidence(RunnerRole,ServiceObserveWaiting));err!=ErrInstallTransaction{t.Fatal("runner role accepted")}
	assertIntegratedReview(t,tx.ServiceReviewSnapshot(),7,3,ServiceWaiting,ServiceHeld)
	out,err=tx.ObserveOfflineLifecycle(installTestID,7,lifecycleEvidence(ControllerRole,ServiceObserveStop))
	if err!=nil{t.Fatal(err)}
	assertIntegratedReview(t,out,8,4,ServiceStopping,ServiceHeld)
	if _,err:=tx.Hold(installTestID,8);err!=nil{t.Fatal(err)}
	held:=tx.ServiceReviewSnapshot()
	assertInstallStatus(t,held.Install,InstallPhaseHeld,9)
	if held.LifecycleAvailable||held.Lifecycle!=(ServiceLifecycleStatus{}){t.Fatal("held view not suppressed")}
	if _,err:=tx.ObserveOfflineLifecycle(installTestID,9,lifecycleEvidence(ControllerRole,ServiceObserveNormalExit));err!=ErrInstallTransaction{t.Fatal("held observation accepted")}
	if _,err:=tx.BeginOfflineLifecycleReview(installTestID,9);err!=ErrInstallTransaction{t.Fatal("held attach accepted")}
	if tx.ServiceReviewSnapshot()!=held{t.Fatal("held review changed")}
}

func TestInstallServiceReviewConcurrentAttach(t *testing.T){
	tx:=registrationReviewedTransaction(t)
	var wg sync.WaitGroup
	results:=make(chan error,16)
	for i:=0;i<16;i++{
		wg.Add(1)
		go func(){defer wg.Done();_,err:=tx.BeginOfflineLifecycleReview(installTestID,4);results<-err}()
	}
	wg.Wait();close(results)
	success:=0
	for err:=range results{if err==nil{success++}else if err!=ErrInstallTransaction{t.Fatal(err)}}
	if success!=1{t.Fatal("unexpected attach count",success)}
	assertIntegratedReview(t,tx.ServiceReviewSnapshot(),5,1,ServiceUnobserved,ServiceUnobserved)
}

func TestInstallServiceReviewConcurrentHold(t *testing.T){
	for i:=0;i<16;i++{
		tx:=attachedServiceTransaction(t)
		var wg sync.WaitGroup
		results:=make(chan error,2)
		wg.Add(2)
		go func(){defer wg.Done();_,err:=tx.Hold(installTestID,5);results<-err}()
		go func(){defer wg.Done();_,err:=tx.ObserveOfflineLifecycle(installTestID,5,lifecycleEvidence(ControllerRole,ServiceObserveWaiting));results<-err}()
		wg.Wait();close(results)
		success:=0
		for err:=range results{if err==nil{success++}else if err!=ErrInstallTransaction{t.Fatal(err)}}
		if success!=1{t.Fatal("both transitions accepted or rejected")}
		out:=tx.ServiceReviewSnapshot()
		if out.Install.Phase==InstallPhaseLifecycleReview{
			assertIntegratedReview(t,out,6,2,ServiceWaiting,ServiceUnobserved)
			if _,err:=tx.Hold(installTestID,6);err!=nil{t.Fatal(err)}
			out=tx.ServiceReviewSnapshot()
		}
		if out.Install.Phase!=InstallPhaseHeld||out.LifecycleAvailable||out.Lifecycle!=(ServiceLifecycleStatus{}){t.Fatal("hold did not fence review")}
		if _,err:=tx.ObserveOfflineLifecycle(installTestID,out.Install.Revision,lifecycleEvidence(AgentRole,ServiceObserveWaiting));err!=ErrInstallTransaction{t.Fatal("post-hold update accepted")}
	}
}
