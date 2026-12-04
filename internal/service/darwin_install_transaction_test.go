package service

import (
	"strings"
	"sync"
	"testing"
)

const installTestID = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"

func newInstallTestTransaction(t *testing.T)*DarwinInstallTransaction{
	t.Helper()
	tx,err:=NewDarwinInstallTransaction(installTestID,syntheticInstallPreviewInput())
	if err!=nil{t.Fatal(err)}
	return tx
}

func reservationFixture() InstallReservationEvidence{
	return InstallReservationEvidence{installTestID,ProposedServiceBase,true,true,true}
}

func stagedFixture() InstallStagedEvidence{
	agent:=syntheticProtectedPaths(AgentRole)
	agent[7].SHA256=strings.Repeat("a",64)
	return InstallStagedEvidence{installTestID,syntheticProtectedPaths(ControllerRole),agent,true,true,true}
}

func assertInstallStatus(t *testing.T,got InstallTransactionStatus,phase InstallPhase,revision uint64){
	t.Helper()
	if got!=(InstallTransactionStatus{TransactionID:installTestID,Revision:revision,Phase:phase}){
		t.Fatal("unexpected status or authority",got)
	}
}

func TestDarwinInstallTransactionReview(t *testing.T){
	in:=syntheticInstallPreviewInput()
	tx,err:=NewDarwinInstallTransaction(installTestID,in)
	if err!=nil{t.Fatal(err)}
	// Mutation of the caller's input must not change retained evidence.
	in.Identities[0].Groups[0]=0
	in.Pins[0].SHA256=""
	in.Ancestors[0].UID=502
	assertInstallStatus(t,tx.Snapshot(),InstallPhasePreview,1)
	got,err:=tx.RecordReservation(1,reservationFixture())
	if err!=nil{t.Fatal(err)}
	assertInstallStatus(t,got,InstallPhaseReserved,2)
	if _,err:=tx.RecordReservation(1,reservationFixture());err!=ErrInstallTransaction{t.Fatal("replay accepted")}
	got,err=tx.ReviewStaged(2,stagedFixture())
	if err!=nil{t.Fatal(err)}
	assertInstallStatus(t,got,InstallPhaseReviewed,3)
	if _,err:=tx.ReviewStaged(2,stagedFixture());err!=ErrInstallTransaction{t.Fatal("review replay accepted")}
	assertInstallStatus(t,tx.Snapshot(),InstallPhaseReviewed,3)
	got,err=tx.Hold(installTestID,3)
	if err!=nil{t.Fatal(err)}
	assertInstallStatus(t,got,InstallPhaseHeld,4)
	if _,err:=tx.Hold(installTestID,4);err!=ErrInstallTransaction{t.Fatal("terminal hold changed")}
}

func TestDarwinInstallTransactionReservationDenials(t *testing.T){
	for _,tc:=range []struct{name string; change func(*InstallReservationEvidence)}{
		{"wrong namespace",func(e *InstallReservationEvidence){e.Namespace="/tmp"}},
		{"not exclusive",func(e *InstallReservationEvidence){e.ExclusiveCreationObserved=false}},
		{"plist conflict",func(e *InstallReservationEvidence){e.PlistsStillAbsentObserved=false}},
		{"label conflict",func(e *InstallReservationEvidence){e.LabelsStillUnregisteredObserved=false}},
	}{
		t.Run(tc.name,func(t *testing.T){
			tx:=newInstallTestTransaction(t)
			e:=reservationFixture();tc.change(&e)
			got,err:=tx.RecordReservation(1,e)
			if err!=ErrInstallTransaction||got!=(InstallTransactionStatus{}){t.Fatal("bad reservation accepted")}
			assertInstallStatus(t,tx.Snapshot(),InstallPhaseHeld,2)
			if _,err:=tx.RecordReservation(2,reservationFixture());err!=ErrInstallTransaction{t.Fatal("held transaction resumed")}
		})
	}
}

func TestDarwinInstallTransactionStagingDenials(t *testing.T){
	for _,tc:=range []struct{name string; change func(*InstallStagedEvidence)}{
		{"partial staging",func(e *InstallStagedEvidence){e.Agent=nil}},
		{"wrong pin",func(e *InstallStagedEvidence){e.Agent[7].SHA256=testPathDigest}},
		{"unsafe state",func(e *InstallStagedEvidence){e.Agent[8].Mode=0755}},
		{"wrong role",func(e *InstallStagedEvidence){e.Agent=e.Controller}},
		{"shared ancestor mismatch",func(e *InstallStagedEvidence){e.Agent[0].GID=80}},
		{"changed original ancestor",func(e *InstallStagedEvidence){e.Controller[0].GID=80;e.Agent[0].GID=80}},
		{"plist conflict",func(e *InstallStagedEvidence){e.PlistsStillAbsentObserved=false}},
		{"label conflict",func(e *InstallStagedEvidence){e.LabelsStillUnregisteredObserved=false}},
		{"override conflict",func(e *InstallStagedEvidence){e.NoOverridesObserved=false}},
	}{
		t.Run(tc.name,func(t *testing.T){
			tx:=newInstallTestTransaction(t)
			if _,err:=tx.RecordReservation(1,reservationFixture());err!=nil{t.Fatal(err)}
			e:=stagedFixture();tc.change(&e)
			got,err:=tx.ReviewStaged(2,e)
			if err!=ErrInstallTransaction||got!=(InstallTransactionStatus{}){t.Fatal("bad staging accepted")}
			assertInstallStatus(t,tx.Snapshot(),InstallPhaseHeld,3)
			if _,err:=tx.ReviewStaged(3,stagedFixture());err!=ErrInstallTransaction{t.Fatal("held transaction resumed")}
		})
	}
}

func TestDarwinInstallTransactionStaleAndConcurrent(t *testing.T){
	tx:=newInstallTestTransaction(t)
	e:=reservationFixture()
	e.TransactionID=testPathDigest
	if _,err:=tx.RecordReservation(1,e);err!=ErrInstallTransaction{t.Fatal("wrong transaction accepted")}
	if _,err:=tx.ReviewStaged(1,stagedFixture());err!=ErrInstallTransaction{t.Fatal("out of order review accepted")}
	assertInstallStatus(t,tx.Snapshot(),InstallPhasePreview,1)
	var wg sync.WaitGroup
	results:=make(chan error,16)
	for i:=0;i<16;i++{
		wg.Add(1)
		go func(){defer wg.Done();_,err:=tx.RecordReservation(1,reservationFixture());results<-err}()
	}
	wg.Wait();close(results)
	success:=0
	for err:=range results{
		if err==nil{success++}else if err!=ErrInstallTransaction{t.Fatal(err)}
	}
	if success!=1{t.Fatal("expected one transition",success)}
	assertInstallStatus(t,tx.Snapshot(),InstallPhaseReserved,2)
	if _,err:=tx.Hold(installTestID,1);err!=ErrInstallTransaction{t.Fatal("stale hold accepted")}
	assertInstallStatus(t,tx.Snapshot(),InstallPhaseReserved,2)
	if _,err:=tx.Hold(installTestID,2);err!=nil{t.Fatal(err)}
	assertInstallStatus(t,tx.Snapshot(),InstallPhaseHeld,3)
}
