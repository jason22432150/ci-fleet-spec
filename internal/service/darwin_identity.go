package service

import "errors"

// ErrIdentityReview is deliberately generic; account details are not logged.
var ErrIdentityReview = errors.New("service identity review unavailable")

type Role string

const (
	ControllerRole Role = "controller"
	AgentRole Role = "agent"
	RunnerRole Role = "runner"
)

// IdentityEvidence is an asserted, synthetic directory-service observation.
// It is not an authenticated OS lookup, credential, or installation permit.
// Groups must include the primary GID and all effective supplementary GIDs.
type IdentityEvidence struct {
	Role Role
	Name string
	UID uint32
	GID uint32
	Groups []uint32
	LocalAccount bool
	UniqueUID bool
	UniquePrimaryGID bool
	MembershipComplete bool
	Admin bool
	InteractiveLoginDisabled bool
}

// IdentityReview never confers authority, even for a valid observation.
type IdentityReview struct {
	SeparationConsistent bool
	HostIdentityVerified bool
	InstallAllowed bool
	AdmissionAllowed bool
}

// ReviewDarwinIdentities checks a complete three-role snapshot against a
// conservative proposed policy. No directory-service or process access.
func ReviewDarwinIdentities(records []IdentityEvidence) (IdentityReview,error) {
	return reviewDarwinIdentities(records,nil)
}

// SharedSystemGroupEvidence is an asserted mapping, not verified OS identity.
type SharedSystemGroupEvidence struct {
	Name string
	GID uint32
}

// ReviewDarwinIdentitiesWithSystemGroups is a separate diagnostic policy.
// Explicitly mapped system supplementary groups may overlap; private
// resource access, host identity and installation remain unverified.
func ReviewDarwinIdentitiesWithSystemGroups(records []IdentityEvidence, evidence []SharedSystemGroupEvidence) (IdentityReview,error) {
	if len(evidence)>2 {return IdentityReview{},ErrIdentityReview}
	shared:=make(map[uint32]bool,len(evidence))
	for _,e:=range evidence {
		if !((e.Name=="everyone"&&e.GID==12)||(e.Name=="localaccounts"&&e.GID==61))||shared[e.GID] {
			return IdentityReview{},ErrIdentityReview
		}
		shared[e.GID]=true
	}
	return reviewDarwinIdentities(records,shared)
}

func reviewDarwinIdentities(records []IdentityEvidence, shared map[uint32]bool) (IdentityReview,error) {
	denied := func()(IdentityReview,error){return IdentityReview{},ErrIdentityReview}
	if len(records)!=3 {return denied()}
	names := map[Role]string{ControllerRole:"_cifleetctl",AgentRole:"_cifleetagent",RunnerRole:"cifleet"}
	roles:=make(map[Role]bool,3)
	uids:=make(map[uint32]bool,3)
	gids:=make(map[uint32]bool,3)
	groups:=make(map[Role]map[uint32]bool,3)
	for _,r:=range records {
		name,known:=names[r.Role]
		if !known||roles[r.Role]||r.Name!=name||
			r.UID==0||r.GID==0||r.UID>2147483647||r.GID>2147483647||
			uids[r.UID]||gids[r.GID]||
			!r.LocalAccount||!r.UniqueUID||!r.UniquePrimaryGID||
			!r.MembershipComplete||r.Admin||len(r.Groups)==0||len(r.Groups)>256 {
			return denied()
		}
		// Controller and Agent are noninteractive; the existing Runner's
		// login-shell policy needs separate review and is not asserted here.
		if r.Role!=RunnerRole&&!r.InteractiveLoginDisabled {return denied()}
		roles[r.Role]=true
		uids[r.UID]=true
		gids[r.GID]=true
		member:=make(map[uint32]bool,len(r.Groups))
		for _,gid:=range r.Groups {
			// Darwin wheel=0 and admin=80. Admin assertion also covers
			// nested/directory-service membership not represented here.
			if gid==0||gid==80||gid>2147483647||member[gid] {return denied()}
			member[gid]=true
		}
		if !member[r.GID] {return denied()}
		groups[r.Role]=member
	}
	// Neither proposed universal group may be a managed primary group.
	for gid:=range gids {
		if gid==12||gid==61 {return denied()}
	}
	for _,pair:=range [][2]Role{{ControllerRole,AgentRole},{ControllerRole,RunnerRole},{AgentRole,RunnerRole}} {
		for gid:=range groups[pair[0]] {
			if groups[pair[1]][gid]&&!shared[gid] {return denied()}
		}
	}
	return IdentityReview{SeparationConsistent:true},nil
}
