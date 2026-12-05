package service

import "testing"

func syntheticWindowsIdentities() []WindowsServiceIdentityEvidence {
	out := make([]WindowsServiceIdentityEvidence, 0, 2)
	for _, role := range []Role{ControllerRole, AgentRole} {
		name, _ := proposedWindowsService(role)
		sid := proposedWindowsSID(role)
		out = append(out, WindowsServiceIdentityEvidence{
			Role: role, ServiceName: name, AccountName: `NT SERVICE\`+name,
			ServiceSID: sid, TokenUserSID: sid, VirtualAccountObserved: true,
			NameMappingComplete: true, TokenReviewComplete: true, PrivilegeReviewComplete: true,
			NoAdministrativeAccess: true, NoInteractiveLogon: true, NoPeerResourceAccess: true,
			RestrictedServiceSIDObserved: true,
		})
	}
	return out
}

func TestWindowsServiceIdentity(t *testing.T) {
	in := syntheticWindowsIdentities()
	if in[0].ServiceSID == in[1].ServiceSID || proposedWindowsSID(RunnerRole) != "" {
		t.Fatal("invalid role SID separation")
	}
	if out, err := ReviewWindowsServiceIdentities(in); err != nil || out != (IdentityReview{SeparationConsistent: true}) {
		t.Fatal("valid assertions rejected", out, err)
	}
	for _, tc := range []struct {
		name string
		edit func([]WindowsServiceIdentityEvidence)
	}{
		{"duplicate", func(e []WindowsServiceIdentityEvidence) { e[1] = e[0] }},
		{"runner", func(e []WindowsServiceIdentityEvidence) { e[0].Role = RunnerRole }},
		{"name case", func(e []WindowsServiceIdentityEvidence) { e[0].ServiceName = "cifleetservicev1controller" }},
		{"system account", func(e []WindowsServiceIdentityEvidence) { e[0].AccountName = "LocalSystem" }},
		{"peer SID", func(e []WindowsServiceIdentityEvidence) { e[0].ServiceSID = e[1].ServiceSID }},
		{"system token", func(e []WindowsServiceIdentityEvidence) { e[0].TokenUserSID = "S-1-5-18" }},
		{"not virtual", func(e []WindowsServiceIdentityEvidence) { e[0].VirtualAccountObserved = false }},
		{"mapping incomplete", func(e []WindowsServiceIdentityEvidence) { e[0].NameMappingComplete = false }},
		{"token incomplete", func(e []WindowsServiceIdentityEvidence) { e[0].TokenReviewComplete = false }},
		{"privilege incomplete", func(e []WindowsServiceIdentityEvidence) { e[0].PrivilegeReviewComplete = false }},
		{"admin", func(e []WindowsServiceIdentityEvidence) { e[0].NoAdministrativeAccess = false }},
		{"interactive", func(e []WindowsServiceIdentityEvidence) { e[0].NoInteractiveLogon = false }},
		{"peer access", func(e []WindowsServiceIdentityEvidence) { e[0].NoPeerResourceAccess = false }},
		{"unrestricted SID", func(e []WindowsServiceIdentityEvidence) { e[0].RestrictedServiceSIDObserved = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := syntheticWindowsIdentities()
			tc.edit(bad)
			if out, err := ReviewWindowsServiceIdentities(bad); err != ErrWindowsServiceIdentity || out != (IdentityReview{}) {
				t.Fatal("unsafe evidence accepted")
			}
		})
	}
	if _, err := ReviewWindowsServiceIdentities(in[:1]); err != ErrWindowsServiceIdentity {
		t.Fatal("missing role accepted")
	}
}

func syntheticWindowsVacancy() WindowsSCMVacancyEvidence {
	e := WindowsSCMVacancyEvidence{
		LocalManagerObserved: true, EnumerationComplete: true,
		CaseInsensitiveReviewComplete: true, ActiveRegistryViewReviewed: true, StableObservation: true,
	}
	for _, role := range []Role{ControllerRole, AgentRole} {
		name, display := proposedWindowsService(role)
		e.Roles = append(e.Roles, WindowsSCMRoleVacancyEvidence{
			Role: role, ServiceName: name, DisplayName: display,
			NameAbsentObserved: true, DisplayNameAbsentObserved: true, RegistryKeyAbsentObserved: true,
			NoPendingDeletionObserved: true, NoAssociatedProcessObserved: true, NoIncomingDependencyObserved: true,
		})
	}
	return e
}

func TestWindowsSCMVacancy(t *testing.T) {
	if out, err := ReviewWindowsSCMVacancy(syntheticWindowsVacancy()); err != nil || out != (WindowsSCMVacancyReview{VacancyConsistent: true}) {
		t.Fatal("valid vacancy assertions rejected", out, err)
	}
	for _, tc := range []struct {
		name string
		edit func(*WindowsSCMVacancyEvidence)
	}{
		{"remote", func(e *WindowsSCMVacancyEvidence) { e.LocalManagerObserved = false }},
		{"partial enumeration", func(e *WindowsSCMVacancyEvidence) { e.EnumerationComplete = false }},
		{"case collisions unchecked", func(e *WindowsSCMVacancyEvidence) { e.CaseInsensitiveReviewComplete = false }},
		{"registry incomplete", func(e *WindowsSCMVacancyEvidence) { e.ActiveRegistryViewReviewed = false }},
		{"unstable", func(e *WindowsSCMVacancyEvidence) { e.StableObservation = false }},
		{"missing role", func(e *WindowsSCMVacancyEvidence) { e.Roles = e.Roles[:1] }},
		{"duplicate", func(e *WindowsSCMVacancyEvidence) { e.Roles[1] = e.Roles[0] }},
		{"wrong name", func(e *WindowsSCMVacancyEvidence) { e.Roles[0].ServiceName = "CIFleetPreviewController" }},
		{"wrong display", func(e *WindowsSCMVacancyEvidence) { e.Roles[0].DisplayName = "other" }},
		{"name occupied", func(e *WindowsSCMVacancyEvidence) { e.Roles[0].NameAbsentObserved = false }},
		{"display occupied", func(e *WindowsSCMVacancyEvidence) { e.Roles[0].DisplayNameAbsentObserved = false }},
		{"registry occupied", func(e *WindowsSCMVacancyEvidence) { e.Roles[0].RegistryKeyAbsentObserved = false }},
		{"pending deletion", func(e *WindowsSCMVacancyEvidence) { e.Roles[0].NoPendingDeletionObserved = false }},
		{"process", func(e *WindowsSCMVacancyEvidence) { e.Roles[0].NoAssociatedProcessObserved = false }},
		{"dependency", func(e *WindowsSCMVacancyEvidence) { e.Roles[0].NoIncomingDependencyObserved = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := syntheticWindowsVacancy()
			tc.edit(&e)
			if out, err := ReviewWindowsSCMVacancy(e); err != ErrWindowsSCMVacancy || out != (WindowsSCMVacancyReview{}) {
				t.Fatal("unsafe vacancy accepted")
			}
		})
	}
}
