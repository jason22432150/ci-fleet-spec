package service

import (
	"strings"
	"sync"
	"testing"
)

func linuxInstallInput()LinuxInstallPreviewInput{
	return LinuxInstallPreviewInput{
		Identities:syntheticLinuxIdentities(),
		Pins:[]InstallRolePin{{ControllerRole,testPathDigest},{AgentRole,strings.Repeat("a",64)}},
		ExecutableNamespaceAbsentObserved:true,StateNamespaceAbsentObserved:true,
		Vacancy:syntheticSystemdVacancy(),
	}
}
func linuxReservation()LinuxInstallReservationEvidence{
	return LinuxInstallReservationEvidence{
		TransactionID:installTestID,ExecutableNamespace:ProposedLinuxServiceBase,StateNamespace:ProposedLinuxStateBase,
		ExecutableExclusiveCreationObserved:true,StateExclusiveCreationObserved:true,Vacancy:syntheticSystemdVacancy(),
	}
}
func linuxStage()LinuxInstallStagedEvidence{
	agent:=syntheticLinuxProtectedPaths(AgentRole)
	agent[6].SHA256=strings.Repeat("a",64)
	return LinuxInstallStagedEvidence{installTestID,syntheticLinuxProtectedPaths(ControllerRole),agent,syntheticSystemdVacancy()}
}
func newLinuxTransaction(t *testing.T)*LinuxInstallTransaction{
	t.Helper()
	tx,err:=NewLinuxInstallTransaction(installTestID,linuxInstallInput())
	if err!=nil{t.Fatal(err)}
	return tx
}
func assertLinuxInstall(t *testing.T,out InstallServiceReview,phase InstallPhase,rev uint64){
	t.Helper()
	assertInstallStatus(t,out.Install,phase,rev)
	if out.LifecycleAvailable||out.Lifecycle!=(ServiceLifecycleStatus{}){t.Fatal("unexpected lifecycle")}
}
func linuxStagedTransaction(t *testing.T)*LinuxInstallTransaction{
	t.Helper()
	tx:=newLinuxTransaction(t)
	if _,err:=tx.RecordReservation(1,linuxReservation());err!=nil{t.Fatal(err)}
	if _,err:=tx.ReviewStaged(2,linuxStage());err!=nil{t.Fatal(err)}
	return tx
}
func TestLinuxInstallTransactionSequence(t *testing.T){
	in:=linuxInstallInput()
	tx,err:=NewLinuxInstallTransaction(installTestID,in)
	if err!=nil{t.Fatal(err)}
	in.Identities[0].Groups[0]=0
	in.Pins[0].SHA256=""
	assertLinuxInstall(t,tx.Snapshot(),InstallPhasePreview,1)
	if _,err:=tx.BeginOfflineLifecycleReview(1,linuxStage());err!=ErrInstallTransaction{t.Fatal("premature review")}
	out,err:=tx.RecordReservation(1,linuxReservation())
	if err!=nil{t.Fatal(err)}
	assertLinuxInstall(t,out,InstallPhaseReserved,2)
	stage:=linuxStage()
	out,err=tx.ReviewStaged(2,stage)
	if err!=nil{t.Fatal(err)}
	assertLinuxInstall(t,out,InstallPhaseReviewed,3)
	stage.Controller[0].Mode=0777
	out,err=tx.BeginOfflineLifecycleReview(3,linuxStage())
	if err!=nil{t.Fatal(err)}
	assertIntegratedReview(t,out,4,1,ServiceUnobserved,ServiceUnobserved)
	out,err=tx.ObserveOfflineLifecycle(installTestID,4,lifecycleEvidence(ControllerRole,ServiceObserveWaiting))
	if err!=nil{t.Fatal(err)}
	assertIntegratedReview(t,out,5,2,ServiceWaiting,ServiceUnobserved)
	out,err=tx.ObserveOfflineLifecycle(installTestID,5,lifecycleEvidence(AgentRole,ServiceObserveWaiting))
	if err!=nil{t.Fatal(err)}
	assertIntegratedReview(t,out,6,3,ServiceWaiting,ServiceWaiting)
	out,err=tx.ObserveOfflineLifecycle(installTestID,6,lifecycleEvidence(AgentRole,ServiceObserveFailure))
	if err!=ErrInstallTransaction||out!=(InstallServiceReview{}){t.Fatal("failure accepted")}
	assertIntegratedReview(t,tx.Snapshot(),7,4,ServiceWaiting,ServiceHeld)
	if _,err:=tx.ObserveOfflineLifecycle(installTestID,6,lifecycleEvidence(ControllerRole,ServiceObserveStop));err!=ErrInstallTransaction{t.Fatal("stale update accepted")}
	out,err=tx.ObserveOfflineLifecycle(installTestID,7,lifecycleEvidence(ControllerRole,ServiceObserveStop))
	if err!=nil{t.Fatal(err)}
	assertIntegratedReview(t,out,8,5,ServiceStopping,ServiceHeld)
	out,err=tx.ObserveOfflineLifecycle(installTestID,8,lifecycleEvidence(ControllerRole,ServiceObserveNormalExit))
	if err!=nil{t.Fatal(err)}
	assertIntegratedReview(t,out,9,6,ServiceExited,ServiceHeld)
	out,err=tx.Hold(installTestID,9)
	if err!=nil{t.Fatal(err)}
	assertLinuxInstall(t,out,InstallPhaseHeld,10)
	if _,err:=tx.BeginOfflineLifecycleReview(10,linuxStage());err!=ErrInstallTransaction{t.Fatal("held attached")}
	if _,err:=tx.ObserveOfflineLifecycle(installTestID,10,lifecycleEvidence(AgentRole,ServiceObserveWaiting));err!=ErrInstallTransaction{t.Fatal("held update accepted")}
	assertLinuxInstall(t,tx.Snapshot(),InstallPhaseHeld,10)
}

func TestLinuxInstallTransactionPreviewDenials(t *testing.T){
	for _,tc:=range []struct{name string;change func(*LinuxInstallPreviewInput)}{
		{"existing executable namespace",func(e *LinuxInstallPreviewInput){e.ExecutableNamespaceAbsentObserved=false}},
		{"existing state namespace",func(e *LinuxInstallPreviewInput){e.StateNamespaceAbsentObserved=false}},
		{"invalid identity",func(e *LinuxInstallPreviewInput){e.Identities[0].UID=0}},
		{"duplicate pin",func(e *LinuxInstallPreviewInput){e.Pins[1].SHA256=e.Pins[0].SHA256}},
		{"incomplete pins",func(e *LinuxInstallPreviewInput){e.Pins=e.Pins[:1]}},
		{"unit conflict",func(e *LinuxInstallPreviewInput){e.Vacancy.Roles[0].Slots[0].AbsenceObserved=false}},
	}{
		t.Run(tc.name,func(t *testing.T){
			in:=linuxInstallInput();tc.change(&in)
			if tx,err:=NewLinuxInstallTransaction(installTestID,in);err!=ErrInstallTransaction||tx!=nil{t.Fatal("unsafe preview accepted")}
		})
	}
}

func TestLinuxInstallTransactionReservationDenials(t *testing.T){
	for _,tc:=range []struct{name string;change func(*LinuxInstallReservationEvidence)}{
		{"wrong executable namespace",func(e *LinuxInstallReservationEvidence){e.ExecutableNamespace="/tmp"}},
		{"wrong state namespace",func(e *LinuxInstallReservationEvidence){e.StateNamespace=ProposedLinuxServiceBase}},
		{"executable not exclusive",func(e *LinuxInstallReservationEvidence){e.ExecutableExclusiveCreationObserved=false}},
		{"state not exclusive",func(e *LinuxInstallReservationEvidence){e.StateExclusiveCreationObserved=false}},
		{"unit conflict",func(e *LinuxInstallReservationEvidence){e.Vacancy.Roles[1].Slots[1].AbsenceObserved=false}},
	}{
		t.Run(tc.name,func(t *testing.T){
			tx:=newLinuxTransaction(t)
			e:=linuxReservation();tc.change(&e)
			if out,err:=tx.RecordReservation(1,e);err!=ErrInstallTransaction||out!=(InstallServiceReview{}){t.Fatal("unsafe reservation accepted")}
			assertLinuxInstall(t,tx.Snapshot(),InstallPhaseHeld,2)
		})
	}
}

func TestLinuxInstallTransactionStageDenials(t *testing.T){
	for _,tc:=range []struct{name string;change func(*LinuxInstallStagedEvidence)}{
		{"wrong pin",func(e *LinuxInstallStagedEvidence){e.Agent[6].SHA256=testPathDigest}},
		{"missing role",func(e *LinuxInstallStagedEvidence){e.Agent=nil}},
		{"shared root mismatch",func(e *LinuxInstallStagedEvidence){e.Agent[0].Links++}},
		{"unsafe state",func(e *LinuxInstallStagedEvidence){e.Controller[11].Mode=0755}},
		{"unit conflict",func(e *LinuxInstallStagedEvidence){e.Vacancy.Roles[0].NotLoadedObserved=false}},
	}{
		t.Run(tc.name,func(t *testing.T){
			tx:=newLinuxTransaction(t)
			if _,err:=tx.RecordReservation(1,linuxReservation());err!=nil{t.Fatal(err)}
			e:=linuxStage();tc.change(&e)
			if out,err:=tx.ReviewStaged(2,e);err!=ErrInstallTransaction||out!=(InstallServiceReview{}){t.Fatal("unsafe staged review")}
			assertLinuxInstall(t,tx.Snapshot(),InstallPhaseHeld,3)
		})
	}
}

func TestLinuxInstallTransactionRecheckDenials(t *testing.T){
	for _,tc:=range []struct{name string;change func(*LinuxInstallStagedEvidence)}{
		{"changed binary size",func(e *LinuxInstallStagedEvidence){e.Agent[6].Size++}},
		{"changed shared ancestor",func(e *LinuxInstallStagedEvidence){e.Controller[0].Links++;e.Agent[0].Links++}},
		{"changed state",func(e *LinuxInstallStagedEvidence){e.Controller[11].Links++}},
		{"late drop-in",func(e *LinuxInstallStagedEvidence){e.Vacancy.Roles[0].Slots[1].AbsenceObserved=false}},
	}{
		t.Run(tc.name,func(t *testing.T){
			tx:=linuxStagedTransaction(t)
			e:=linuxStage();tc.change(&e)
			if out,err:=tx.BeginOfflineLifecycleReview(3,e);err!=ErrInstallTransaction||out!=(InstallServiceReview{}){t.Fatal("changed staged evidence accepted")}
			assertLinuxInstall(t,tx.Snapshot(),InstallPhaseHeld,4)
		})
	}
}

func TestLinuxInstallTransactionConcurrentFence(t *testing.T){
	tx:=linuxStagedTransaction(t)
	e:=linuxStage();e.TransactionID=testPathDigest
	if _,err:=tx.BeginOfflineLifecycleReview(3,e);err!=ErrInstallTransaction{t.Fatal("wrong ID accepted")}
	assertLinuxInstall(t,tx.Snapshot(),InstallPhaseReviewed,3)
	var wg sync.WaitGroup
	results:=make(chan error,16)
	for i:=0;i<16;i++{
		wg.Add(1)
		go func(){defer wg.Done();_,err:=tx.BeginOfflineLifecycleReview(3,linuxStage());results<-err}()
	}
	wg.Wait();close(results)
	success:=0
	for err:=range results{if err==nil{success++}else if err!=ErrInstallTransaction{t.Fatal(err)}}
	if success!=1{t.Fatal("unexpected attach count",success)}
	assertIntegratedReview(t,tx.Snapshot(),4,1,ServiceUnobserved,ServiceUnobserved)
	// Hold and lifecycle update compete for one current outer revision.
	ch:=make(chan error,2)
	wg.Add(2)
	go func(){defer wg.Done();_,err:=tx.Hold(installTestID,4);ch<-err}()
	go func(){defer wg.Done();_,err:=tx.ObserveOfflineLifecycle(installTestID,4,lifecycleEvidence(ControllerRole,ServiceObserveWaiting));ch<-err}()
	wg.Wait();close(ch)
	success=0
	for err:=range ch{if err==nil{success++}else if err!=ErrInstallTransaction{t.Fatal(err)}}
	if success!=1{t.Fatal("concurrent transition not fenced")}
	out:=tx.Snapshot()
	if out.Install.Phase==InstallPhaseLifecycleReview{
		assertIntegratedReview(t,out,5,2,ServiceWaiting,ServiceUnobserved)
		if _,err:=tx.Hold(installTestID,5);err!=nil{t.Fatal(err)}
	}
	out=tx.Snapshot()
	if out.Install.Phase!=InstallPhaseHeld||out.LifecycleAvailable||out.Lifecycle!=(ServiceLifecycleStatus{}){t.Fatal("hold not fenced")}
}
