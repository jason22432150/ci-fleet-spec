package service

// Proposed Linux namespace only. These paths are never opened or created
// by the review. Executable and writable state have separate roots.
const ProposedLinuxServiceBase = "/opt/ci-fleet/service-v1"
const ProposedLinuxStateBase = "/var/lib/ci-fleet/service-v1"

// LinuxProtectedPathEvidence is caller-asserted metadata, not native
// observation or authenticated proof. NoACL includes access and default
// POSIX ACLs. The xattr review must include security.capability.
type LinuxProtectedPathEvidence struct {
	ProtectedPathEvidence
	NoSymlinkTraversal bool
	XattrReviewComplete bool
	NoFileCapabilities bool
	MountPolicyConsistent bool
}

// ReviewLinuxProtectedPaths checks exactly one proposed role layout,
// with both service identities reviewed. expectedDigest is independent
// asserted input, not a verified release signature. No filesystem IO.
func ReviewLinuxProtectedPaths(role Role,identities []LinuxIdentityEvidence,expectedDigest string,records []LinuxProtectedPathEvidence)(ProtectedPathReview,error){
	deny:=func()(ProtectedPathReview,error){return ProtectedPathReview{},ErrProtectedPathReview}
	if (role!=ControllerRole&&role!=AgentRole)||!validServiceDigest(expectedDigest){return deny()}
	if _,err:=ReviewLinuxIdentities(identities);err!=nil{return deny()}
	var uid,gid uint32
	for _,r:=range identities{if r.Role==role{uid,gid=r.UID,r.GID}}
	root:=ProposedLinuxServiceBase+"/"+string(role)
	rules:=[]pathRule{
		{"/",PathDirectory,0,0,0755,false},
		{"/opt",PathDirectory,0,0,0755,false},
		{"/opt/ci-fleet",PathDirectory,0,0,0755,false},
		{ProposedLinuxServiceBase,PathDirectory,0,0,0755,false},
		{root,PathDirectory,0,0,0755,false},
		{root+"/bin",PathDirectory,0,0,0755,false},
		{root+"/bin/cifleet-"+string(role),PathRegular,0,0,0555,false},
		{"/var",PathDirectory,0,0,0755,false},
		{"/var/lib",PathDirectory,0,0,0755,false},
		{"/var/lib/ci-fleet",PathDirectory,0,0,0755,false},
		{ProposedLinuxStateBase,PathDirectory,0,0,0755,false},
		{ProposedLinuxStateBase+"/"+string(role),PathDirectory,uid,gid,0700,false},
	}
	if len(records)!=len(rules){return deny()}
	byPath:=make(map[string]LinuxProtectedPathEvidence,len(records))
	for _,r:=range records{
		if _,ok:=byPath[r.Path];ok{return deny()}
		byPath[r.Path]=r
	}
	for _,rule:=range rules{
		r,ok:=byPath[rule.path]
		if !ok||r.Kind!=rule.kind||r.UID!=rule.uid||r.GID!=rule.gid||
			r.Mode!=rule.mode||r.Links==0||!r.NoACL||!r.StableObservation||
			!r.NoSymlinkTraversal||!r.XattrReviewComplete||!r.NoFileCapabilities||
			!r.MountPolicyConsistent{return deny()}
		if rule.kind==PathRegular{
			if r.Links!=1||r.Size<256||r.Size>256<<20||r.SHA256!=expectedDigest{return deny()}
		}else if r.SHA256!=""||r.Size<0{return deny()}
	}
	return ProtectedPathReview{LayoutConsistent:true},nil
}
