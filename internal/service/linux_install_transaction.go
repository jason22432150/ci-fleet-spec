package service

import "sync"

// LinuxInstallPreviewInput describes a fresh-install review only.
// All evidence is asserted. No filesystem or manager operation occurs.
type LinuxInstallPreviewInput struct {
	Identities []LinuxIdentityEvidence
	Pins []InstallRolePin
	ExecutableNamespaceAbsentObserved bool
	StateNamespaceAbsentObserved bool
	Vacancy SystemdVacancyEvidence
}

type LinuxInstallReservationEvidence struct {
	TransactionID string
	ExecutableNamespace string
	StateNamespace string
	ExecutableExclusiveCreationObserved bool
	StateExclusiveCreationObserved bool
	Vacancy SystemdVacancyEvidence
}

type LinuxInstallStagedEvidence struct {
	TransactionID string
	Controller []LinuxProtectedPathEvidence
	Agent []LinuxProtectedPathEvidence
	Vacancy SystemdVacancyEvidence
}

// LinuxInstallTransaction is an in-memory, offline review. No authority,
// persistent fencing, actual reservation, or installation is provided.
// Do not copy after initialization.
type LinuxInstallTransaction struct {
	mu sync.Mutex
	status InstallTransactionStatus
	identities []LinuxIdentityEvidence
	pins map[Role]string
	staged map[string]LinuxProtectedPathEvidence
	lifecycle *OfflineServiceLifecycle
}

func NewLinuxInstallTransaction(id string,in LinuxInstallPreviewInput)(*LinuxInstallTransaction,error){
	if !validServiceDigest(id)||!in.ExecutableNamespaceAbsentObserved||!in.StateNamespaceAbsentObserved{
		return nil,ErrInstallTransaction
	}
	if _,err:=ReviewLinuxIdentities(in.Identities);err!=nil{return nil,ErrInstallTransaction}
	if _,err:=ReviewSystemdVacancy(in.Vacancy);err!=nil{return nil,ErrInstallTransaction}
	// Reuse the independent two-role pin validator, but never expose its
	// model or initialize the transaction lifecycle before staged review.
	if _,err:=NewOfflineServiceLifecycle(id,in.Pins);err!=nil{return nil,ErrInstallTransaction}
	t:=&LinuxInstallTransaction{
		status:InstallTransactionStatus{TransactionID:id,Revision:1,Phase:InstallPhasePreview},
		identities:append([]LinuxIdentityEvidence(nil),in.Identities...),
		pins:make(map[Role]string,2),
	}
	for i:=range t.identities{
		t.identities[i].Groups=append([]uint32(nil),t.identities[i].Groups...)
	}
	for _,p:=range in.Pins{t.pins[p.Role]=p.SHA256}
	return t,nil
}

func(t *LinuxInstallTransaction)matches(id string,rev uint64,phase InstallPhase)bool{
	return t.status.TransactionID!=""&&t.status.TransactionID==id&&t.status.Revision==rev&&t.status.Phase==phase
}
func(t *LinuxInstallTransaction)advance(phase InstallPhase){
	t.status.Phase=phase
	t.status.Revision++
}
func(t *LinuxInstallTransaction)viewLocked()InstallServiceReview{
	out:=InstallServiceReview{Install:t.status}
	if t.status.Phase==InstallPhaseLifecycleReview&&t.lifecycle!=nil{
		out.LifecycleAvailable=true
		out.Lifecycle=t.lifecycle.Snapshot()
	}
	return out
}

func(t *LinuxInstallTransaction)Snapshot()InstallServiceReview{
	if t==nil{return InstallServiceReview{}}
	t.mu.Lock();defer t.mu.Unlock()
	return t.viewLocked()
}

func(t *LinuxInstallTransaction)RecordReservation(rev uint64,e LinuxInstallReservationEvidence)(InstallServiceReview,error){
	if t==nil{return InstallServiceReview{},ErrInstallTransaction}
	t.mu.Lock();defer t.mu.Unlock()
	if !t.matches(e.TransactionID,rev,InstallPhasePreview){return InstallServiceReview{},ErrInstallTransaction}
	_,err:=ReviewSystemdVacancy(e.Vacancy)
	if err!=nil||e.ExecutableNamespace!=ProposedLinuxServiceBase||e.StateNamespace!=ProposedLinuxStateBase||
		!e.ExecutableExclusiveCreationObserved||!e.StateExclusiveCreationObserved{
		t.advance(InstallPhaseHeld)
		return InstallServiceReview{},ErrInstallTransaction
	}
	t.advance(InstallPhaseReserved)
	return t.viewLocked(),nil
}

// validateStage checks both role layouts against the retained identities
// and original pins. Shared path claims must agree exactly.
func(t *LinuxInstallTransaction)validateStage(e LinuxInstallStagedEvidence)(map[string]LinuxProtectedPathEvidence,error){
	if _,err:=ReviewSystemdVacancy(e.Vacancy);err!=nil{return nil,ErrInstallTransaction}
	paths:=make(map[string]LinuxProtectedPathEvidence,24)
	for _,r:=range []struct{role Role;records []LinuxProtectedPathEvidence}{
		{ControllerRole,e.Controller},{AgentRole,e.Agent},
	}{
		if _,err:=ReviewLinuxProtectedPaths(r.role,t.identities,t.pins[r.role],r.records);err!=nil{return nil,ErrInstallTransaction}
		for _,p:=range r.records{
			if prior,ok:=paths[p.Path];ok&&p!=prior{return nil,ErrInstallTransaction}
			paths[p.Path]=p
		}
	}
	return paths,nil
}

func(t *LinuxInstallTransaction)ReviewStaged(rev uint64,e LinuxInstallStagedEvidence)(InstallServiceReview,error){
	if t==nil{return InstallServiceReview{},ErrInstallTransaction}
	t.mu.Lock();defer t.mu.Unlock()
	if !t.matches(e.TransactionID,rev,InstallPhaseReserved){return InstallServiceReview{},ErrInstallTransaction}
	paths,err:=t.validateStage(e)
	if err!=nil{t.advance(InstallPhaseHeld);return InstallServiceReview{},ErrInstallTransaction}
	t.staged=paths
	t.advance(InstallPhaseReviewed)
	return t.viewLocked(),nil
}

// BeginOfflineLifecycleReview rechecks vacancy and exact staged claims.
// Unlike Darwin, there is no production unit candidate in this contract;
// systemd remains vacant, not registered. Never authorize execution.
func(t *LinuxInstallTransaction)BeginOfflineLifecycleReview(rev uint64,e LinuxInstallStagedEvidence)(InstallServiceReview,error){
	if t==nil{return InstallServiceReview{},ErrInstallTransaction}
	t.mu.Lock();defer t.mu.Unlock()
	if !t.matches(e.TransactionID,rev,InstallPhaseReviewed)||t.lifecycle!=nil{return InstallServiceReview{},ErrInstallTransaction}
	hold:=func()(InstallServiceReview,error){t.advance(InstallPhaseHeld);return InstallServiceReview{},ErrInstallTransaction}
	paths,err:=t.validateStage(e)
	if err!=nil||len(paths)!=len(t.staged){return hold()}
	for path,p:=range paths{if prior,ok:=t.staged[path];!ok||p!=prior{return hold()}}
	lifecycle,err:=NewOfflineServiceLifecycle(t.status.TransactionID,[]InstallRolePin{
		{ControllerRole,t.pins[ControllerRole]},{AgentRole,t.pins[AgentRole]},
	})
	if err!=nil{return hold()}
	t.lifecycle=lifecycle
	t.advance(InstallPhaseLifecycleReview)
	return t.viewLocked(),nil
}

// Outer revision fences all inner changes, including failed observations
// that move a role to held. The private model is diagnostic only.
func(t *LinuxInstallTransaction)ObserveOfflineLifecycle(id string,rev uint64,e ServiceProcessEvidence)(InstallServiceReview,error){
	if t==nil{return InstallServiceReview{},ErrInstallTransaction}
	t.mu.Lock();defer t.mu.Unlock()
	if !t.matches(id,rev,InstallPhaseLifecycleReview)||t.lifecycle==nil{return InstallServiceReview{},ErrInstallTransaction}
	before:=t.lifecycle.Snapshot()
	_,err:=t.lifecycle.Observe(id,before.Revision,e)
	if after:=t.lifecycle.Snapshot();after.Revision!=before.Revision{t.advance(InstallPhaseLifecycleReview)}
	if err!=nil{return InstallServiceReview{},ErrInstallTransaction}
	return t.viewLocked(),nil
}

func(t *LinuxInstallTransaction)Hold(id string,rev uint64)(InstallServiceReview,error){
	if t==nil{return InstallServiceReview{},ErrInstallTransaction}
	t.mu.Lock();defer t.mu.Unlock()
	if t.status.TransactionID==""||t.status.TransactionID!=id||t.status.Revision!=rev||t.status.Phase==InstallPhaseHeld{
		return InstallServiceReview{},ErrInstallTransaction
	}
	t.advance(InstallPhaseHeld)
	return t.viewLocked(),nil
}
