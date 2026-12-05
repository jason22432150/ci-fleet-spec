package service

import (
	"bytes"
	"testing"
)

func registrationFixture() InstallRegistrationEvidence{
	s:=stagedFixture()
	in:=syntheticInstallPreviewInput()
	e:=InstallRegistrationEvidence{
		TransactionID:installTestID,Controller:s.Controller,Agent:s.Agent,
		LaunchDaemons:in.Ancestors[4],
	}
	for _,role:=range []Role{ControllerRole,AgentRole}{
		dest,raw:=disabledRegistrationCandidate(role)
		e.Candidates=append(e.Candidates,RegistrationCandidateEvidence{role,dest,raw,true,true,true})
	}
	return e
}

func reviewedInstallTransaction(t *testing.T)*DarwinInstallTransaction{
	t.Helper()
	tx:=newInstallTestTransaction(t)
	if _,err:=tx.RecordReservation(1,reservationFixture());err!=nil{t.Fatal(err)}
	if _,err:=tx.ReviewStaged(2,stagedFixture());err!=nil{t.Fatal(err)}
	return tx
}

func TestDarwinDisabledRegistrationReview(t *testing.T){
	tx:=reviewedInstallTransaction(t)
	e:=registrationFixture()
	e.Candidates[0],e.Candidates[1]=e.Candidates[1],e.Candidates[0]
	got,err:=tx.ReviewDisabledRegistration(3,e)
	if err!=nil{t.Fatal(err)}
	assertInstallStatus(t,got,InstallPhaseRegistrationReviewed,4)
	if _,err:=tx.ReviewDisabledRegistration(3,e);err!=ErrInstallTransaction{t.Fatal("replay accepted")}
	assertInstallStatus(t,tx.Snapshot(),InstallPhaseRegistrationReviewed,4)
	got,err=tx.Hold(installTestID,4)
	if err!=nil{t.Fatal(err)}
	assertInstallStatus(t,got,InstallPhaseHeld,5)
}

func TestDarwinDisabledRegistrationDenials(t *testing.T){
	for _,tc:=range []struct{name string;change func(*InstallRegistrationEvidence)}{
		{"missing role",func(e *InstallRegistrationEvidence){e.Candidates=e.Candidates[:1]}},
		{"duplicate role",func(e *InstallRegistrationEvidence){e.Candidates[1]=e.Candidates[0]}},
		{"runner role",func(e *InstallRegistrationEvidence){e.Candidates[0].Role=RunnerRole}},
		{"wrong destination",func(e *InstallRegistrationEvidence){e.Candidates[0].Destination="/tmp/other.plist"}},
		{"existing destination",func(e *InstallRegistrationEvidence){e.Candidates[0].DestinationAbsentObserved=false}},
		{"registered label",func(e *InstallRegistrationEvidence){e.Candidates[0].LabelUnregisteredObserved=false}},
		{"persisted override",func(e *InstallRegistrationEvidence){e.Candidates[0].NoOverrideObserved=false}},
		{"role substitution",func(e *InstallRegistrationEvidence){e.Candidates[0].Plist=e.Candidates[1].Plist}},
		{"enabled",func(e *InstallRegistrationEvidence){e.Candidates[0].Plist=bytes.Replace(e.Candidates[0].Plist,[]byte("<key>Disabled</key>\n\t<true/>"),[]byte("<key>Disabled</key>\n\t<false/>"),1)}},
		{"run at load",func(e *InstallRegistrationEvidence){e.Candidates[0].Plist=bytes.Replace(e.Candidates[0].Plist,[]byte("<key>RunAtLoad</key>\n\t<false/>"),[]byte("<key>RunAtLoad</key>\n\t<true/>"),1)}},
		{"keep alive",func(e *InstallRegistrationEvidence){e.Candidates[0].Plist=bytes.Replace(e.Candidates[0].Plist,[]byte("<key>KeepAlive</key>\n\t<false/>"),[]byte("<key>KeepAlive</key>\n\t<true/>"),1)}},
		{"extra trigger",func(e *InstallRegistrationEvidence){e.Candidates[0].Plist=bytes.Replace(e.Candidates[0].Plist,[]byte("</dict>"),[]byte("<key>StartInterval</key><integer>1</integer></dict>"),1)}},
		{"duplicate key",func(e *InstallRegistrationEvidence){e.Candidates[0].Plist=bytes.Replace(e.Candidates[0].Plist,[]byte("</dict>"),[]byte("<key>Disabled</key><false/></dict>"),1)}},
		{"extra argument",func(e *InstallRegistrationEvidence){e.Candidates[0].Plist=bytes.Replace(e.Candidates[0].Plist,[]byte("</array>"),[]byte("<string>unexpected</string></array>"),1)}},
		{"noncanonical bytes",func(e *InstallRegistrationEvidence){e.Candidates[0].Plist=append(e.Candidates[0].Plist,'\n')}},
		{"wrong account",func(e *InstallRegistrationEvidence){e.Candidates[0].Plist=bytes.ReplaceAll(e.Candidates[0].Plist,[]byte("_cifleetctl"),[]byte("root"))}},
		{"partial layout",func(e *InstallRegistrationEvidence){e.Agent=nil}},
		{"changed binary",func(e *InstallRegistrationEvidence){e.Agent[7].Size++}},
		{"changed state metadata",func(e *InstallRegistrationEvidence){e.Controller[8].Links++}},
		{"changed registration ancestor",func(e *InstallRegistrationEvidence){e.LaunchDaemons.Mode=0775}},
	}{
		t.Run(tc.name,func(t *testing.T){
			tx:=reviewedInstallTransaction(t)
			e:=registrationFixture();tc.change(&e)
			got,err:=tx.ReviewDisabledRegistration(3,e)
			if err!=ErrInstallTransaction||got!=(InstallTransactionStatus{}){t.Fatal("unsafe registration review accepted")}
			assertInstallStatus(t,tx.Snapshot(),InstallPhaseHeld,4)
			if _,err:=tx.ReviewDisabledRegistration(4,registrationFixture());err!=ErrInstallTransaction{t.Fatal("held transaction resumed")}
		})
	}
}

func TestDarwinDisabledRegistrationStale(t *testing.T){
	tx:=newInstallTestTransaction(t)
	if _,err:=tx.ReviewDisabledRegistration(1,registrationFixture());err!=ErrInstallTransaction{t.Fatal("out of order review")}
	assertInstallStatus(t,tx.Snapshot(),InstallPhasePreview,1)
	tx=reviewedInstallTransaction(t)
	e:=registrationFixture()
	e.TransactionID=testPathDigest
	if _,err:=tx.ReviewDisabledRegistration(3,e);err!=ErrInstallTransaction{t.Fatal("wrong transaction")}
	if _,err:=tx.ReviewDisabledRegistration(2,registrationFixture());err!=ErrInstallTransaction{t.Fatal("stale revision")}
	assertInstallStatus(t,tx.Snapshot(),InstallPhaseReviewed,3)
}
