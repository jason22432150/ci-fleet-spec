package service

import "errors"

var ErrInstallPreview = errors.New("service installation preview unavailable")

// InstallSlotEvidence asserts absence at a fixed destination. Unknown,
// inaccessible, dangling symlink and already-present are not absent.
type InstallSlotEvidence struct {
	Path string
	AbsenceObserved bool
}

// LaunchLabelEvidence asserts that the system-domain label is not registered
// and no persisted enable/disable override is present. No host lookup here.
type LaunchLabelEvidence struct {
	Label string
	UnregisteredObserved bool
	NoOverrideObserved bool
}

type InstallRolePin struct {
	Role Role
	SHA256 string
}

type DarwinInstallPreviewInput struct {
	Identities []IdentityEvidence
	SharedGroups []SharedSystemGroupEvidence
	Ancestors []ProtectedPathEvidence
	Slots []InstallSlotEvidence
	Labels []LaunchLabelEvidence
	Pins []InstallRolePin
}

type InstallStep string

const (
	InstallReviewAuthority InstallStep = "review_operator_authority_and_provenance"
	InstallRecheckPreconditions InstallStep = "recheck_host_identity_and_absence"
	InstallReserveNamespace InstallStep = "reserve_exclusive_namespace"
	InstallStageFiles InstallStep = "stage_pinned_files_without_overwrite"
	InstallReviewStagedFiles InstallStep = "review_staged_paths_and_effective_access"
	InstallReviewRegistration InstallStep = "review_disabled_registration_separately"
)

// DarwinInstallPreview is a non-executable outline. Steps are conceptual
// stages, never commands. No flags grant installation or registration.
type DarwinInstallPreview struct {
	PreconditionsConsistent bool
	HostVerified bool
	InstallAllowed bool
	RegisterAllowed bool
	StartAllowed bool
	AdmissionAllowed bool
	Steps []InstallStep
}

// PreviewDarwinFreshInstall reviews asserted evidence for a fresh two-role
// service namespace. It does not provision accounts, reserve any path,
// authenticate evidence, install, register, or start anything.
func PreviewDarwinFreshInstall(in DarwinInstallPreviewInput)(DarwinInstallPreview,error){
	deny:=func()(DarwinInstallPreview,error){return DarwinInstallPreview{},ErrInstallPreview}
	identity,err:=ReviewDarwinIdentitiesWithSystemGroups(in.Identities,in.SharedGroups)
	if err!=nil||!identity.SeparationConsistent{return deny()}
	// The existing product root must already be protected; never change
	// preexisting P00 paths or automatically create/repair ancestors.
	paths:=map[string]bool{
		"/":true,
		"/Library":true,
		"/Library/Application Support":true,
		"/Library/Application Support/CI-Fleet":false,
		"/Library/LaunchDaemons":false,
	}
	if len(in.Ancestors)!=len(paths){return deny()}
	for _,r:=range in.Ancestors{
		allowAdmin,ok:=paths[r.Path]
		if !ok||r.Kind!=PathDirectory||r.UID!=0||
			(r.GID!=0&&!(allowAdmin&&r.GID==80))||r.Mode!=0755||
			r.Links==0||!r.NoACL||!r.StableObservation||r.SHA256!=""{return deny()}
		delete(paths,r.Path)
	}
	slots:=map[string]bool{
		ProposedServiceBase:true,
		"/Library/LaunchDaemons/com.cifleet.service-v1.controller.plist":true,
		"/Library/LaunchDaemons/com.cifleet.service-v1.agent.plist":true,
	}
	if len(in.Slots)!=len(slots){return deny()}
	for _,r:=range in.Slots{
		if !slots[r.Path]||!r.AbsenceObserved{return deny()}
		delete(slots,r.Path)
	}
	labels:=map[string]bool{"com.cifleet.service-v1.controller":true,"com.cifleet.service-v1.agent":true}
	if len(in.Labels)!=len(labels){return deny()}
	for _,r:=range in.Labels{
		if !labels[r.Label]||!r.UnregisteredObserved||!r.NoOverrideObserved{return deny()}
		delete(labels,r.Label)
	}
	pins:=map[Role]bool{ControllerRole:true,AgentRole:true}
	if len(in.Pins)!=len(pins){return deny()}
	var previous string
	for _,r:=range in.Pins{
		if !pins[r.Role]||!validServiceDigest(r.SHA256)||r.SHA256==previous{return deny()}
		previous=r.SHA256
		delete(pins,r.Role)
	}
	return DarwinInstallPreview{PreconditionsConsistent:true,Steps:[]InstallStep{
		InstallReviewAuthority,InstallRecheckPreconditions,InstallReserveNamespace,
		InstallStageFiles,InstallReviewStagedFiles,InstallReviewRegistration,
	}},nil
}
