package service

import (
	"errors"
	"sync"
)

var ErrLifecycleReview = errors.New("offline service lifecycle review unavailable")

type ServicePhase string

const (
	ServiceUnobserved ServicePhase = "unobserved"
	ServiceWaiting ServicePhase = "process_waiting_observed"
	ServiceStopping ServicePhase = "stop_observed"
	ServiceExited ServicePhase = "normal_exit_observed"
	ServiceHeld ServicePhase = "held_for_manual_review"
)

type ServiceEvent string

const (
	ServiceObserveWaiting ServiceEvent = "observe_waiting"
	ServiceObserveStop ServiceEvent = "observe_stop"
	ServiceObserveNormalExit ServiceEvent = "observe_normal_exit"
	ServiceObserveFailure ServiceEvent = "observe_failure"
)

type ServiceProcessEvidence struct {
	Role Role
	InstanceID string
	PID uint32
	ExecutableSHA256 string
	Event ServiceEvent
	// These are assertions, not authenticated process observations.
	IdentityConsistent bool
	ExitCodeKnown bool
	ExitCode int
	AbsenceObserved bool
}

type ServiceRoleStatus struct {
	Role Role
	Phase ServicePhase
}

type ServiceLifecycleStatus struct {
	ReviewID string
	Revision uint64
	Controller ServiceRoleStatus
	Agent ServiceRoleStatus
	HostVerified bool
	LiveStatusKnown bool
	ControllerReady bool
	AgentReady bool
	StartAllowed bool
	StopAllowed bool
	RestartAllowed bool
	AdmissionAllowed bool
}

type serviceInstance struct {
	id string
	pid uint32
	pin string
}

// OfflineServiceLifecycle is a bounded, in-memory observation model.
// It never creates, signals, waits for or queries a real process. One
// generation per role; no automatic restart or recovery after uncertainty.
type OfflineServiceLifecycle struct {
	mu sync.Mutex
	status ServiceLifecycleStatus
	instances map[Role]serviceInstance
}

func NewOfflineServiceLifecycle(reviewID string,pins []InstallRolePin)(*OfflineServiceLifecycle,error){
	if !validServiceDigest(reviewID)||len(pins)!=2{return nil,ErrLifecycleReview}
	instances:=make(map[Role]serviceInstance,2)
	for _,p:=range pins{
		if (p.Role!=ControllerRole&&p.Role!=AgentRole)||!validServiceDigest(p.SHA256){return nil,ErrLifecycleReview}
		if _,exists:=instances[p.Role];exists{return nil,ErrLifecycleReview}
		instances[p.Role]=serviceInstance{pin:p.SHA256}
	}
	if instances[ControllerRole].pin==instances[AgentRole].pin{return nil,ErrLifecycleReview}
	return &OfflineServiceLifecycle{status:ServiceLifecycleStatus{
		ReviewID:reviewID,Revision:1,
		Controller:ServiceRoleStatus{ControllerRole,ServiceUnobserved},
		Agent:ServiceRoleStatus{AgentRole,ServiceUnobserved},
	},instances:instances},nil
}

func(t *OfflineServiceLifecycle)Snapshot()ServiceLifecycleStatus{
	if t==nil{return ServiceLifecycleStatus{}}
	t.mu.Lock();defer t.mu.Unlock()
	return t.status
}

// Observe requires the current review ID/revision and a known role.
// Unsafe current evidence holds that role, not its independent peer.
// Stale requests are rejected without modifying either role.
func(t *OfflineServiceLifecycle)Observe(reviewID string,revision uint64,e ServiceProcessEvidence)(ServiceLifecycleStatus,error){
	deny:=func()(ServiceLifecycleStatus,error){return ServiceLifecycleStatus{},ErrLifecycleReview}
	if t==nil{return deny()}
	t.mu.Lock();defer t.mu.Unlock()
	if t.status.ReviewID==""||reviewID!=t.status.ReviewID||revision!=t.status.Revision{return deny()}
	var role *ServiceRoleStatus
	var other Role
	switch e.Role{
	case ControllerRole:role=&t.status.Controller;other=AgentRole
	case AgentRole:role=&t.status.Agent;other=ControllerRole
	default:return deny()
	}
	if role.Phase==ServiceHeld||role.Phase==ServiceExited{return deny()}
	hold:=func()(ServiceLifecycleStatus,error){
		role.Phase=ServiceHeld
		t.status.Revision++
		return deny()
	}
	instance:=t.instances[e.Role]
	if e.Event==ServiceObserveFailure{return hold()}
	if !e.IdentityConsistent||!validServiceDigest(e.InstanceID)||e.PID<=1||e.PID>2147483647||e.ExecutableSHA256!=instance.pin{return hold()}
	if role.Phase!=ServiceUnobserved&&(e.InstanceID!=instance.id||e.PID!=instance.pid){return hold()}
	switch e.Event{
	case ServiceObserveWaiting:
		if role.Phase!=ServiceUnobserved||e.ExitCodeKnown||e.ExitCode!=0||e.AbsenceObserved{return hold()}
		peer:=t.instances[other]
		// Refuse reuse even after peer exit: this model has no PID epoch
		// or trusted process-start timestamp to distinguish reuse.
		if e.PID==peer.pid||e.InstanceID==peer.id{return hold()}
		instance.id=e.InstanceID
		instance.pid=e.PID
		t.instances[e.Role]=instance
		role.Phase=ServiceWaiting
	case ServiceObserveStop:
		if role.Phase!=ServiceWaiting||e.ExitCodeKnown||e.ExitCode!=0||e.AbsenceObserved{return hold()}
		role.Phase=ServiceStopping
	case ServiceObserveNormalExit:
		if role.Phase!=ServiceStopping||!e.ExitCodeKnown||e.ExitCode!=0||!e.AbsenceObserved{return hold()}
		role.Phase=ServiceExited
	default:return hold()
	}
	t.status.Revision++
	return t.status,nil
}
