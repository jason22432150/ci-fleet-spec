package service

// LinuxIdentityEvidence contains asserted NSS/account and effective-access
// review results. Numeric IDs are not allocated by this package.
// No local Linux Runner account is required by the hosted routing design.
type LinuxIdentityEvidence struct {
	Role Role
	Name string
	GroupName string
	UID uint32
	GID uint32
	Groups []uint32
	LocalAccount bool
	UniqueUID bool
	UniquePrimaryGID bool
	NameMappingComplete bool
	MembershipComplete bool
	PrivateGroupMembersOnly bool
	InteractiveLoginDisabled bool
	PasswordLocked bool
	PrivilegeReviewComplete bool
	PrivilegedAccessObserved bool
}

// ReviewLinuxIdentities accepts exactly two asserted non-root service
// identities, each with its own same-named private primary group and no
// supplementary groups. No distro-specific numeric admin-group allowlist.
// Positive results are consistency only, never OS identity verification.
func ReviewLinuxIdentities(records []LinuxIdentityEvidence)(IdentityReview,error){
	deny:=func()(IdentityReview,error){return IdentityReview{},ErrIdentityReview}
	if len(records)!=2{return deny()}
	roles:=make(map[Role]bool,2)
	uids:=make(map[uint32]bool,2)
	gids:=make(map[uint32]bool,2)
	for _,r:=range records{
		var name string
		switch r.Role{
		case ControllerRole:name="cifleetctl"
		case AgentRole:name="cifleetagent"
		default:return deny()
		}
		if roles[r.Role]||r.Name!=name||r.GroupName!=name||
			r.UID==0||r.GID==0||r.UID>2147483647||r.GID>2147483647||
			uids[r.UID]||gids[r.GID]||
			!r.LocalAccount||!r.UniqueUID||!r.UniquePrimaryGID||
			!r.NameMappingComplete||!r.MembershipComplete||!r.PrivateGroupMembersOnly||
			!r.InteractiveLoginDisabled||!r.PasswordLocked||
			!r.PrivilegeReviewComplete||r.PrivilegedAccessObserved||
			len(r.Groups)!=1||r.Groups[0]!=r.GID{return deny()}
		// 65534 is the conventional overflow/nobody ID, unsuitable
		// for this proposed policy even if a caller claims uniqueness.
		if r.UID==65534||r.GID==65534{return deny()}
		roles[r.Role]=true
		uids[r.UID]=true
		gids[r.GID]=true
	}
	return IdentityReview{SeparationConsistent:true},nil
}
