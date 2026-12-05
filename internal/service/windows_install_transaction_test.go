package service

import (
 "strings"
 "sync"
 "testing"
)

func windowsTransactionInput() WindowsInstallPreviewInput {
 return WindowsInstallPreviewInput{
 FutureIdentityClaims:syntheticWindowsIdentities(),
 Pins:[]InstallRolePin{{ControllerRole,strings.Repeat("a",64)},{AgentRole,strings.Repeat("b",64)}},
 ExecutableNamespaceAbsentObserved:true,StateNamespaceAbsentObserved:true,
 Vacancy:syntheticWindowsVacancy(),
 }
}
func windowsTransactionID() string { return strings.Repeat("c",64) }
func windowsTransactionReservation() WindowsInstallReservationEvidence {
 return WindowsInstallReservationEvidence{TransactionID:windowsTransactionID(),ExecutableNamespace:ProposedWindowsServiceBase,StateNamespace:ProposedWindowsStateBase,ExecutableExclusiveCreationObserved:true,StateExclusiveCreationObserved:true,Vacancy:syntheticWindowsVacancy()}
}
func windowsTransactionStage() WindowsInstallStagedEvidence {
 return WindowsInstallStagedEvidence{TransactionID:windowsTransactionID(),Controller:syntheticWindowsProtectedPaths(ControllerRole,strings.Repeat("a",64)),Agent:syntheticWindowsProtectedPaths(AgentRole,strings.Repeat("b",64)),Vacancy:syntheticWindowsVacancy()}
}
func windowsTx(t *testing.T) *WindowsInstallTransaction {
 t.Helper()
 tx,err:=NewWindowsInstallTransaction(windowsTransactionID(),windowsTransactionInput())
 if err!=nil {t.Fatal(err)}
 return tx
}
func windowsTxStaged(t *testing.T) *WindowsInstallTransaction {
 t.Helper()
 tx:=windowsTx(t)
 if _,err:=tx.RecordReservation(1,windowsTransactionReservation());err!=nil{t.Fatal(err)}
 if _,err:=tx.ReviewStaged(2,windowsTransactionStage());err!=nil{t.Fatal(err)}
 return tx
}
func TestWindowsInstallTransactionSequence(t *testing.T){
 tx:=windowsTxStaged(t)
 out,err:=tx.BeginOfflineLifecycleReview(3,windowsTransactionStage())
 if err!=nil||!out.LifecycleAvailable||out.Install.Revision!=4||out.Lifecycle.Revision!=1||out.Install.InstallAllowed||out.Install.StartAllowed||out.Lifecycle.StartAllowed{t.Fatal(out,err)}
 e:=ServiceProcessEvidence{Role:ControllerRole,InstanceID:strings.Repeat("d",64),PID:123,ExecutableSHA256:strings.Repeat("a",64),Event:ServiceObserveWaiting,IdentityConsistent:true}
 out,err=tx.ObserveOfflineLifecycle(windowsTransactionID(),4,e)
 if err!=nil||out.Install.Revision!=5||out.Lifecycle.Controller.Phase!=ServiceWaiting{t.Fatal(out,err)}
 if _,err=tx.ObserveOfflineLifecycle(windowsTransactionID(),4,e);err!=ErrInstallTransaction{t.Fatal("stale accepted")}
 e.Role=AgentRole;e.Event=ServiceObserveFailure
 if _,err=tx.ObserveOfflineLifecycle(windowsTransactionID(),5,e);err!=ErrInstallTransaction{t.Fatal("failure accepted")}
 out=tx.Snapshot()
 if out.Install.Revision!=6||out.Lifecycle.Agent.Phase!=ServiceHeld||out.Lifecycle.Controller.Phase!=ServiceWaiting{t.Fatal(out)}
 out,err=tx.Hold(windowsTransactionID(),6)
 if err!=nil||out.Install.Phase!=InstallPhaseHeld||out.LifecycleAvailable||out.Lifecycle!=(ServiceLifecycleStatus{}){t.Fatal(out,err)}
 if _,err=tx.ObserveOfflineLifecycle(windowsTransactionID(),7,e);err!=ErrInstallTransaction{t.Fatal("held update accepted")}
}
func TestWindowsInstallTransactionDenials(t *testing.T){
 for _,tc:=range []struct{name string;edit func(*WindowsInstallPreviewInput)}{
 {"identity",func(e *WindowsInstallPreviewInput){e.FutureIdentityClaims[0].NoAdministrativeAccess=false}},
 {"pin",func(e *WindowsInstallPreviewInput){e.Pins[1].SHA256=e.Pins[0].SHA256}},
 {"occupied state",func(e *WindowsInstallPreviewInput){e.StateNamespaceAbsentObserved=false}},
 {"occupied executable",func(e *WindowsInstallPreviewInput){e.ExecutableNamespaceAbsentObserved=false}},
 {"vacancy",func(e *WindowsInstallPreviewInput){e.Vacancy.Roles[0].NameAbsentObserved=false}},
 }{t.Run(tc.name,func(t *testing.T){e:=windowsTransactionInput();tc.edit(&e);if tx,err:=NewWindowsInstallTransaction(windowsTransactionID(),e);tx!=nil||err!=ErrInstallTransaction{t.Fatal("invalid preview accepted")}})}
 for _,tc:=range []struct{name string;edit func(*WindowsInstallStagedEvidence)}{
 {"pin",func(e *WindowsInstallStagedEvidence){e.Agent[6].SHA256=strings.Repeat("a",64)}},
 {"shared root",func(e *WindowsInstallStagedEvidence){e.Agent[0].Links++}},
 {"ACL",func(e *WindowsInstallStagedEvidence){e.Controller[6].NonNullDACLObserved=false}},
 {"registry",func(e *WindowsInstallStagedEvidence){e.Vacancy.Roles[0].RegistryKeyAbsentObserved=false}},
 }{t.Run("stage "+tc.name,func(t *testing.T){tx:=windowsTx(t);if _,err:=tx.RecordReservation(1,windowsTransactionReservation());err!=nil{t.Fatal(err)};e:=windowsTransactionStage();tc.edit(&e);if _,err:=tx.ReviewStaged(2,e);err!=ErrInstallTransaction||tx.Snapshot().Install.Phase!=InstallPhaseHeld{t.Fatal("invalid stage not held")}})}
 tx:=windowsTx(t);e:=windowsTransactionReservation();e.StateExclusiveCreationObserved=false
 if _,err:=tx.RecordReservation(1,e);err!=ErrInstallTransaction||tx.Snapshot().Install.Phase!=InstallPhaseHeld{t.Fatal("unsafe reservation")}
 tx=windowsTxStaged(t);s:=windowsTransactionStage();s.Controller[6].Size++
 if _,err:=tx.BeginOfflineLifecycleReview(3,s);err!=ErrInstallTransaction||tx.Snapshot().Install.Phase!=InstallPhaseHeld{t.Fatal("changed layout accepted")}
}
func TestWindowsInstallTransactionConcurrentAttach(t *testing.T){
 tx:=windowsTxStaged(t)
 var wg sync.WaitGroup
 results:=make(chan error,16)
 for i:=0;i<16;i++{wg.Add(1);go func(){defer wg.Done();_,err:=tx.BeginOfflineLifecycleReview(3,windowsTransactionStage());results<-err}()}
 wg.Wait();close(results)
 count:=0
 for err:=range results{if err==nil{count++}else if err!=ErrInstallTransaction{t.Fatal(err)}}
 if count!=1||tx.Snapshot().Install.Revision!=4{t.Fatal("invalid concurrent attachment",count)}
}
