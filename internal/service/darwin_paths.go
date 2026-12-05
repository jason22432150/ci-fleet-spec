package service

import (
	"encoding/hex"
	"errors"
)

var ErrProtectedPathReview = errors.New("service protected path review unavailable")

// ProposedServiceBase is a design namespace only, separate from P00 and
// the non-installable launchd preview. No paths are opened or created here.
const ProposedServiceBase = "/Library/Application Support/CI-Fleet/service-v1"

type PathKind string

const (
	PathDirectory PathKind = "directory"
	PathRegular PathKind = "regular"
)

// ProtectedPathEvidence describes an asserted lstat/ACL observation.
// Mode contains Unix permission and special bits, not file type bits.
// NoACL requires a complete observation with no extended ACL entries.
// StableObservation is an assertion, not a TOCTOU defense.
type ProtectedPathEvidence struct {
	Path string
	Kind PathKind
	UID uint32
	GID uint32
	Mode uint32
	Links uint64
	NoACL bool
	StableObservation bool
	Size int64
	SHA256 string
}

type ProtectedPathReview struct {
	LayoutConsistent bool
	HostPathsVerified bool
	InstallAllowed bool
	AdmissionAllowed bool
}

type pathRule struct {
	path string
	kind PathKind
	uid uint32
	gid uint32
	mode uint32
	allowAdminGroup bool
}

func validServiceDigest(s string) bool {
	if len(s)!=64 { return false }
	b,err:=hex.DecodeString(s)
	if err!=nil||hex.EncodeToString(b)!=s { return false }
	for _,v:=range b {if v!=0{return true}}
	return false
}

// ReviewDarwinProtectedPaths validates complete asserted metadata for exactly
// one role. expectedDigest is an asserted external pin, not an authenticated
// release signature. All results retain denied authority.
func ReviewDarwinProtectedPaths(role Role, identities []IdentityEvidence, shared []SharedSystemGroupEvidence, expectedDigest string, records []ProtectedPathEvidence) (ProtectedPathReview,error) {
	deny:=func()(ProtectedPathReview,error){return ProtectedPathReview{},ErrProtectedPathReview}
	if (role!=ControllerRole&&role!=AgentRole)||!validServiceDigest(expectedDigest){return deny()}
	identity,err:=ReviewDarwinIdentitiesWithSystemGroups(identities,shared)
	if err!=nil||!identity.SeparationConsistent {return deny()}
	var uid,gid uint32
	for _,r:=range identities {if r.Role==role {uid,gid=r.UID,r.GID}}
	root:=ProposedServiceBase+"/"+string(role)
	rules:=[]pathRule{
		{"/",PathDirectory,0,0,0755,true},
		{"/Library",PathDirectory,0,0,0755,true},
		{"/Library/Application Support",PathDirectory,0,0,0755,true},
		{"/Library/Application Support/CI-Fleet",PathDirectory,0,0,0755,false},
		{ProposedServiceBase,PathDirectory,0,0,0755,false},
		{root,PathDirectory,0,0,0755,false},
		{root+"/bin",PathDirectory,0,0,0755,false},
		{root+"/bin/cifleet-"+string(role),PathRegular,0,0,0555,false},
		{root+"/state",PathDirectory,uid,gid,0700,false},
	}
	if len(records)!=len(rules){return deny()}
	byPath:=make(map[string]ProtectedPathEvidence,len(records))
	for _,r:=range records {
		if _,exists:=byPath[r.Path];exists {return deny()}
		byPath[r.Path]=r
	}
	for _,rule:=range rules {
		r,ok:=byPath[rule.path]
		if !ok||r.Kind!=rule.kind||r.UID!=rule.uid||
			(r.GID!=rule.gid&&!(rule.allowAdminGroup&&r.GID==80))||
			r.Mode!=rule.mode||!r.NoACL||!r.StableObservation||r.Links==0 {
			return deny()
		}
		if rule.kind==PathRegular {
			if r.Links!=1||r.Size<256||r.Size>256<<20||r.SHA256!=expectedDigest {return deny()}
		} else if r.SHA256!="" {return deny()}
	}
	return ProtectedPathReview{LayoutConsistent:true},nil
}
