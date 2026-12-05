package service

import "sync"

// WindowsInstallPreviewInput describes a fresh-install review only.
// All evidence is asserted. FutureIdentityClaims are hypothetical post-install
// token expectations, not concurrent observations of a vacant SCM.
// No filesystem or manager operation occurs.
type WindowsInstallPreviewInput struct {
	FutureIdentityClaims []WindowsServiceIdentityEvidence
	Pins []InstallRolePin
	ExecutableNamespaceAbsentObserved bool
	StateNamespaceAbsentObserved bool
	Vacancy WindowsSCMVacancyEvidence
}

type WindowsInstallReservationEvidence struct {
	TransactionID string
	ExecutableNamespace string
	StateNamespace string
	ExecutableExclusiveCreationObserved bool
	StateExclusiveCreationObserved bool
	Vacancy WindowsSCMVacancyEvidence
}

type WindowsInstallStagedEvidence struct {
	TransactionID string
	Controller []WindowsProtectedPathEvidence
	Agent []WindowsProtectedPathEvidence
	Vacancy WindowsSCMVacancyEvidence
}

// WindowsInstallTransaction is an in-memory, offline review. No authority,
// persistent fencing, actual reservation, or installation is provided.
// Do not copy after initialization.
type WindowsInstallTransaction struct {
	mu sync.Mutex
	status InstallTransactionStatus
	pins map[Role]string
	staged map[string]WindowsProtectedPathEvidence
	lifecycle *OfflineServiceLifecycle
}

func NewWindowsInstallTransaction(id string,in WindowsInstallPreviewInput)(*WindowsInstallTransaction,error){
	if !validServiceDigest(id)||!in.ExecutableNamespaceAbsentObserved||!in.StateNamespaceAbsentObserved{
		return nil,ErrInstallTransaction
	}
	if _,err:=ReviewWindowsServiceIdentities(in.FutureIdentityClaims);err!=nil{return nil,ErrInstallTransaction}
	if _,err:=ReviewWindowsSCMVacancy(in.Vacancy);err!=nil{return nil,ErrInstallTransaction}
	// Reuse the independent two-role pin validator, but never expose its
	// model or initialize the transaction lifecycle before staged review.
	if _,err:=NewOfflineServiceLifecycle(id,in.Pins);err!=nil{return nil,ErrInstallTransaction}
	t:=&WindowsInstallTransaction{
		status:InstallTransactionStatus{TransactionID:id,Revision:1,Phase:InstallPhasePreview},
		pins:make(map[Role]string,2),
	}
	for _,p:=range in.Pins{t.pins[p.Role]=p.SHA256}
	return t,nil
}

func(t *WindowsInstallTransaction)matches(id string,rev uint64,phase InstallPhase)bool{
	return t.status.TransactionID!=""&&t.status.TransactionID==id&&t.status.Revision==rev&&t.status.Phase==phase
}
func(t *WindowsInstallTransaction)advance(phase InstallPhase){
	t.status.Phase=phase
	t.status.Revision++
}
func(t *WindowsInstallTransaction)viewLocked()InstallServiceReview{
	out:=InstallServiceReview{Install:t.status}
	if t.status.Phase==InstallPhaseLifecycleReview&&t.lifecycle!=nil{
		out.LifecycleAvailable=true
		out.Lifecycle=t.lifecycle.Snapshot()
	}
	return out
}

func(t *WindowsInstallTransaction)Snapshot()InstallServiceReview{
	if t==nil{return InstallServiceReview{}}
	t.mu.Lock();defer t.mu.Unlock()
	return t.viewLocked()
}

func(t *WindowsInstallTransaction)RecordReservation(rev uint64,e WindowsInstallReservationEvidence)(InstallServiceReview,error){
	if t==nil{return InstallServiceReview{},ErrInstallTransaction}
	t.mu.Lock();defer t.mu.Unlock()
	if !t.matches(e.TransactionID,rev,InstallPhasePreview){return InstallServiceReview{},ErrInstallTransaction}
	_,err:=ReviewWindowsSCMVacancy(e.Vacancy)
	if err!=nil||e.ExecutableNamespace!=ProposedWindowsServiceBase||e.StateNamespace!=ProposedWindowsStateBase||
		!e.ExecutableExclusiveCreationObserved||!e.StateExclusiveCreationObserved{
		t.advance(InstallPhaseHeld)
		return InstallServiceReview{},ErrInstallTransaction
	}
	t.advance(InstallPhaseReserved)
	return t.viewLocked(),nil
}

// validateStage checks both role layouts against the original pins. Shared path claims must agree exactly.
func(t *WindowsInstallTransaction)validateStage(e WindowsInstallStagedEvidence)(map[string]WindowsProtectedPathEvidence,error){
	if _,err:=ReviewWindowsSCMVacancy(e.Vacancy);err!=nil{return nil,ErrInstallTransaction}
	paths:=make(map[string]WindowsProtectedPathEvidence,24)
	for _,r:=range []struct{role Role;records []WindowsProtectedPathEvidence}{
		{ControllerRole,e.Controller},{AgentRole,e.Agent},
	}{
		if _,err:=ReviewWindowsProtectedPaths(r.role,t.pins[r.role],r.records);err!=nil{return nil,ErrInstallTransaction}
		for _,p:=range r.records{
			if prior,ok:=paths[p.Path];ok&&p!=prior{return nil,ErrInstallTransaction}
			paths[p.Path]=p
		}
	}
	return paths,nil
}

func(t *WindowsInstallTransaction)ReviewStaged(rev uint64,e WindowsInstallStagedEvidence)(InstallServiceReview,error){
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
// Unlike Darwin, there is no production service registration candidate in this contract;
// SCM remains vacant, not registered. Never authorize execution.
func(t *WindowsInstallTransaction)BeginOfflineLifecycleReview(rev uint64,e WindowsInstallStagedEvidence)(InstallServiceReview,error){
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

// Lifecycle observations are hypothetical process-model inputs, not SCM
// observations of the still-vacant service names.
// Outer revision fences all inner changes, including failed observations
// that move a role to held. The private model is diagnostic only.
func(t *WindowsInstallTransaction)ObserveOfflineLifecycle(id string,rev uint64,e ServiceProcessEvidence)(InstallServiceReview,error){
	if t==nil{return InstallServiceReview{},ErrInstallTransaction}
	t.mu.Lock();defer t.mu.Unlock()
	if !t.matches(id,rev,InstallPhaseLifecycleReview)||t.lifecycle==nil{return InstallServiceReview{},ErrInstallTransaction}
	before:=t.lifecycle.Snapshot()
	_,err:=t.lifecycle.Observe(id,before.Revision,e)
	if after:=t.lifecycle.Snapshot();after.Revision!=before.Revision{t.advance(InstallPhaseLifecycleReview)}
	if err!=nil{return InstallServiceReview{},ErrInstallTransaction}
	return t.viewLocked(),nil
}

func(t *WindowsInstallTransaction)Hold(id string,rev uint64)(InstallServiceReview,error){
	if t==nil{return InstallServiceReview{},ErrInstallTransaction}
	t.mu.Lock();defer t.mu.Unlock()
	if t.status.TransactionID==""||t.status.TransactionID!=id||t.status.Revision!=rev||t.status.Phase==InstallPhaseHeld{
		return InstallServiceReview{},ErrInstallTransaction
	}
	t.advance(InstallPhaseHeld)
	return t.viewLocked(),nil
}
