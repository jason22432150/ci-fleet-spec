package service

import "errors"

var ErrSystemdVacancy = errors.New("offline systemd vacancy review unavailable")

// Conservative proposed lookup roots, including legacy/attached locations.
// This is not a discovered manager UnitPath or a universal distro list.
func systemdReviewRoots() []string {
	return []string{
		"/etc/systemd/system.control",
		"/run/systemd/system.control",
		"/run/systemd/transient",
		"/run/systemd/generator.early",
		"/etc/systemd/system",
		"/etc/systemd/system.attached",
		"/run/systemd/system",
		"/run/systemd/system.attached",
		"/run/systemd/generator",
		"/usr/local/lib/systemd/system",
		"/usr/lib/systemd/system",
		"/lib/systemd/system",
		"/run/systemd/generator.late",
	}
}

func proposedLinuxUnit(role Role) string {
	switch role {
	case ControllerRole, AgentRole:
		return "cifleet-service-v1-"+string(role)+".service"
	default:
		return ""
	}
}

// SystemdVacantSlotEvidence asserts a complete observation of an exact
// path, including symlinks and dangling symlinks. For directory slots
// the entire slot must be absent, not merely free of known .conf files.
type SystemdVacantSlotEvidence struct {
	Path string
	AbsenceObserved bool
	StableObservation bool
}

type SystemdRoleVacancyEvidence struct {
	Role Role
	Unit string
	Slots []SystemdVacantSlotEvidence
	NotLoadedObserved bool
	NoPendingJobObserved bool
	NoAssociatedProcessesObserved bool
	NoAliasOrLinkedUnitObserved bool
	NoIncomingActivationObserved bool
}

type SystemdVacancyEvidence struct {
	SystemManagerObserved bool
	LookupCoverageComplete bool
	NoUnreviewedLookupPathObserved bool
	NoCustomUnitPathObserved bool
	StableObservation bool
	Roles []SystemdRoleVacancyEvidence
}

type SystemdVacancyReview struct {
	VacancyConsistent bool
	HostVerified bool
	InstallAllowed bool
	RegisterAllowed bool
	StartAllowed bool
	AdmissionAllowed bool
}

// All direct unit and drop-in slots are fixed and bounded. Incoming
// dependency links, aliases, activation and manager state require separate
// complete assertions; they cannot be inferred from these exact slots.
func systemdVacancyPaths(role Role) []string {
	unit:=proposedLinuxUnit(role)
	if unit=="" {return nil}
	leaves:=[]string{
		unit,unit+".d",unit+".wants",unit+".requires",unit+".upholds",
		"cifleet-service-v1-.service.d","cifleet-service-.service.d",
		"cifleet-.service.d","service.d",
	}
	roots:=systemdReviewRoots()
	out:=make([]string,0,len(roots)*len(leaves))
	for _,root:=range roots{
		for _,leaf:=range leaves{out=append(out,root+"/"+leaf)}
	}
	return out
}

// ReviewSystemdVacancy reviews asserted absence BEFORE any publication.
// No systemd query, filesystem operation, registration, mask or cleanup.
// Even a fully consistent record is not proof of current manager state.
func ReviewSystemdVacancy(e SystemdVacancyEvidence)(SystemdVacancyReview,error){
	deny:=func()(SystemdVacancyReview,error){return SystemdVacancyReview{},ErrSystemdVacancy}
	if !e.SystemManagerObserved||!e.LookupCoverageComplete||
		!e.NoUnreviewedLookupPathObserved||!e.NoCustomUnitPathObserved||
		!e.StableObservation||len(e.Roles)!=2{return deny()}
	seen:=make(map[Role]bool,2)
	for _,r:=range e.Roles{
		unit:=proposedLinuxUnit(r.Role)
		if unit==""||seen[r.Role]||r.Unit!=unit||!r.NotLoadedObserved||
			!r.NoPendingJobObserved||!r.NoAssociatedProcessesObserved||
			!r.NoAliasOrLinkedUnitObserved||!r.NoIncomingActivationObserved{return deny()}
		seen[r.Role]=true
		expected:=systemdVacancyPaths(r.Role)
		if len(r.Slots)!=len(expected){return deny()}
		byPath:=make(map[string]bool,len(expected))
		for _,s:=range r.Slots{
			if byPath[s.Path]||!s.AbsenceObserved||!s.StableObservation{return deny()}
			byPath[s.Path]=true
		}
		for _,p:=range expected{if !byPath[p]{return deny()}}
	}
	return SystemdVacancyReview{VacancyConsistent:true},nil
}
