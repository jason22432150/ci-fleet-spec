package service

import (
	"errors"
	"sync"
)

var ErrInstallTransaction = errors.New("offline install transaction unavailable")

type InstallPhase string

const (
	InstallPhasePreview InstallPhase = "preview"
	InstallPhaseReserved InstallPhase = "reservation_observed"
	InstallPhaseReviewed InstallPhase = "staged_layout_reviewed"
	InstallPhaseRegistrationReviewed InstallPhase = "disabled_registration_reviewed"
	InstallPhaseLifecycleReview InstallPhase = "offline_lifecycle_review"
	InstallPhaseHeld InstallPhase = "held_for_manual_review"
)

// InstallTransactionStatus is an in-memory diagnostic record, not an
// authenticated journal, durable reservation, or executable instruction.
type InstallTransactionStatus struct {
	TransactionID string
	Revision uint64
	Phase InstallPhase
	HostVerified bool
	InstallAllowed bool
	RegisterAllowed bool
	StartAllowed bool
	CleanupAllowed bool
	AdmissionAllowed bool
}

type InstallReservationEvidence struct {
	TransactionID string
	Namespace string
	ExclusiveCreationObserved bool
	PlistsStillAbsentObserved bool
	LabelsStillUnregisteredObserved bool
}

type InstallStagedEvidence struct {
	TransactionID string
	Controller []ProtectedPathEvidence
	Agent []ProtectedPathEvidence
	PlistsStillAbsentObserved bool
	LabelsStillUnregisteredObserved bool
	NoOverridesObserved bool
}

// DarwinInstallTransaction serializes asserted observations only. Do not
// copy after initialization. No global exclusion or persistence is provided.
type DarwinInstallTransaction struct {
	mu sync.Mutex
	status InstallTransactionStatus
	identities []IdentityEvidence
	shared []SharedSystemGroupEvidence
	pins map[Role]string
	ancestors []ProtectedPathEvidence
	staged map[string]ProtectedPathEvidence
	lifecycle *OfflineServiceLifecycle
}

func NewDarwinInstallTransaction(id string,in DarwinInstallPreviewInput)(*DarwinInstallTransaction,error){
	if !validServiceDigest(id){return nil,ErrInstallTransaction}
	if _,err:=PreviewDarwinFreshInstall(in);err!=nil{return nil,ErrInstallTransaction}
	t:=&DarwinInstallTransaction{
		status:InstallTransactionStatus{TransactionID:id,Revision:1,Phase:InstallPhasePreview},
		identities:append([]IdentityEvidence(nil),in.Identities...),
		shared:append([]SharedSystemGroupEvidence(nil),in.SharedGroups...),
		ancestors:append([]ProtectedPathEvidence(nil),in.Ancestors...),
		pins:make(map[Role]string,2),
	}
	for i:=range t.identities{
		t.identities[i].Groups=append([]uint32(nil),t.identities[i].Groups...)
	}
	for _,p:=range in.Pins{t.pins[p.Role]=p.SHA256}
	return t,nil
}

func(t *DarwinInstallTransaction) Snapshot() InstallTransactionStatus{
	if t==nil{return InstallTransactionStatus{}}
	t.mu.Lock();defer t.mu.Unlock()
	return t.status
}

func(t *DarwinInstallTransaction) matches(id string,revision uint64,phase InstallPhase)bool{
	return t.status.TransactionID!=""&&id==t.status.TransactionID&&revision==t.status.Revision&&phase==t.status.Phase
}

func(t *DarwinInstallTransaction) advance(phase InstallPhase) InstallTransactionStatus{
	t.status.Phase=phase
	t.status.Revision++
	return t.status
}

// RecordReservation records a claimed exclusive creation. This is not an
// OS reservation and must not cause any filesystem mutation.
func(t *DarwinInstallTransaction) RecordReservation(revision uint64,e InstallReservationEvidence)(InstallTransactionStatus,error){
	if t==nil{return InstallTransactionStatus{},ErrInstallTransaction}
	t.mu.Lock();defer t.mu.Unlock()
	if !t.matches(e.TransactionID,revision,InstallPhasePreview){return InstallTransactionStatus{},ErrInstallTransaction}
	if e.Namespace!=ProposedServiceBase||!e.ExclusiveCreationObserved||!e.PlistsStillAbsentObserved||!e.LabelsStillUnregisteredObserved{
		t.advance(InstallPhaseHeld)
		return InstallTransactionStatus{},ErrInstallTransaction
	}
	return t.advance(InstallPhaseReserved),nil
}

// ReviewStaged requires both role layouts and the original independent pins.
// A failed current observation moves to a terminal hold. Stale requests
// do not modify the record. No registration or cleanup is authorized.
func(t *DarwinInstallTransaction) ReviewStaged(revision uint64,e InstallStagedEvidence)(InstallTransactionStatus,error){
	if t==nil{return InstallTransactionStatus{},ErrInstallTransaction}
	t.mu.Lock();defer t.mu.Unlock()
	if !t.matches(e.TransactionID,revision,InstallPhaseReserved){return InstallTransactionStatus{},ErrInstallTransaction}
	hold:=func()(InstallTransactionStatus,error){
		t.advance(InstallPhaseHeld)
		return InstallTransactionStatus{},ErrInstallTransaction
	}
	if !e.PlistsStillAbsentObserved||!e.LabelsStillUnregisteredObserved||!e.NoOverridesObserved{return hold()}
	for _,r:=range []struct{role Role;paths []ProtectedPathEvidence}{{ControllerRole,e.Controller},{AgentRole,e.Agent}}{
		if _,err:=ReviewDarwinProtectedPaths(r.role,t.identities,t.shared,t.pins[r.role],r.paths);err!=nil{return hold()}
	}
	// Shared ancestor claims must agree across the two role observations.
	// The initial ancestor permissions must not change. Directory size and
	// link counts can legitimately change when staging adds children.
	for _,a:=range e.Controller{
		for _,b:=range e.Agent{
			if a.Path==b.Path&&a!=b{return hold()}
		}
		for _,b:=range t.ancestors{
			if a.Path==b.Path&&(a.UID!=b.UID||a.GID!=b.GID||a.Mode!=b.Mode||a.Kind!=b.Kind){return hold()}
		}
	}
	// Retain exact reviewed claims for the later registration review.
	t.staged=make(map[string]ProtectedPathEvidence,13)
	for _,r:=range e.Controller{t.staged[r.Path]=r}
	for _,r:=range e.Agent{t.staged[r.Path]=r}
	return t.advance(InstallPhaseReviewed),nil
}

// Hold records uncertainty or failure. It is terminal in this model:
// no automatic resume, retry, rollback, overwrite, or cleanup.
func(t *DarwinInstallTransaction) Hold(id string,revision uint64)(InstallTransactionStatus,error){
	if t==nil{return InstallTransactionStatus{},ErrInstallTransaction}
	t.mu.Lock();defer t.mu.Unlock()
	if t.status.TransactionID==""||id!=t.status.TransactionID||revision!=t.status.Revision||
		t.status.Phase==InstallPhaseHeld{return InstallTransactionStatus{},ErrInstallTransaction}
	return t.advance(InstallPhaseHeld),nil
}
