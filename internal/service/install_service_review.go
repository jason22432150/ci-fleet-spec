package service

// InstallServiceReview combines two offline observation models. It exposes
// neither a live process handle nor an authorization to operate a service.
// LifecycleAvailable means only that the synthetic review is attached.
type InstallServiceReview struct {
	Install InstallTransactionStatus
	LifecycleAvailable bool
	Lifecycle ServiceLifecycleStatus
}

func(t *DarwinInstallTransaction) serviceReviewLocked() InstallServiceReview {
	out:=InstallServiceReview{Install:t.status}
	if t.status.Phase==InstallPhaseLifecycleReview&&t.lifecycle!=nil{
		out.LifecycleAvailable=true
		out.Lifecycle=t.lifecycle.Snapshot()
	}
	return out
}

// ServiceReviewSnapshot returns one consistent view under the transaction
// lock. A held transaction suppresses the previous lifecycle view.
func(t *DarwinInstallTransaction) ServiceReviewSnapshot() InstallServiceReview {
	if t==nil{return InstallServiceReview{}}
	t.mu.Lock();defer t.mu.Unlock()
	return t.serviceReviewLocked()
}

// BeginOfflineLifecycleReview creates at most one private model from the
// retained role pins after the disabled registration candidate review.
// This is not a registration observation or a start request.
func(t *DarwinInstallTransaction) BeginOfflineLifecycleReview(id string,revision uint64)(InstallServiceReview,error){
	if t==nil{return InstallServiceReview{},ErrInstallTransaction}
	t.mu.Lock();defer t.mu.Unlock()
	if !t.matches(id,revision,InstallPhaseRegistrationReviewed)||t.lifecycle!=nil{
		return InstallServiceReview{},ErrInstallTransaction
	}
	lifecycle,err:=NewOfflineServiceLifecycle(id,[]InstallRolePin{
		{ControllerRole,t.pins[ControllerRole]},
		{AgentRole,t.pins[AgentRole]},
	})
	if err!=nil{
		t.advance(InstallPhaseHeld)
		return InstallServiceReview{},ErrInstallTransaction
	}
	t.lifecycle=lifecycle
	t.advance(InstallPhaseLifecycleReview)
	return t.serviceReviewLocked(),nil
}

// ObserveOfflineLifecycle uses the outer transaction revision as the sole
// caller-visible update fence. The inner revision is obtained while holding
// the outer lock. Lock order is transaction then lifecycle, never reversed.
// A current invalid role observation may change the inner model to Held;
// even on an error that change advances the outer revision. Stale or
// unknown-role requests do not change either revision.
func(t *DarwinInstallTransaction) ObserveOfflineLifecycle(id string,revision uint64,e ServiceProcessEvidence)(InstallServiceReview,error){
	if t==nil{return InstallServiceReview{},ErrInstallTransaction}
	t.mu.Lock();defer t.mu.Unlock()
	if !t.matches(id,revision,InstallPhaseLifecycleReview)||t.lifecycle==nil{
		return InstallServiceReview{},ErrInstallTransaction
	}
	before:=t.lifecycle.Snapshot()
	_,err:=t.lifecycle.Observe(id,before.Revision,e)
	after:=t.lifecycle.Snapshot()
	if after.Revision!=before.Revision{t.advance(InstallPhaseLifecycleReview)}
	if err!=nil{return InstallServiceReview{},ErrInstallTransaction}
	return t.serviceReviewLocked(),nil
}
