package service

import (
	"strings"
	"testing"
)

const testPathDigest = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"

func syntheticProtectedPaths(role Role) []ProtectedPathEvidence {
	root:=ProposedServiceBase+"/"+string(role)
	uid:=uint32(401)
	if role==AgentRole {uid=402}
	paths:=[]string{"/","/Library","/Library/Application Support","/Library/Application Support/CI-Fleet",ProposedServiceBase,root,root+"/bin",root+"/bin/cifleet-"+string(role),root+"/state"}
	out:=make([]ProtectedPathEvidence,len(paths))
	for i,p:=range paths {
		out[i]=ProtectedPathEvidence{Path:p,Kind:PathDirectory,Mode:0755,Links:2,NoACL:true,StableObservation:true}
	}
	out[2].GID=80
	out[7].Kind=PathRegular
	out[7].Mode=0555
	out[7].Links=1
	out[7].Size=4096
	out[7].SHA256=testPathDigest
	out[8].UID=uid
	out[8].GID=uid
	out[8].Mode=0700
	return out
}

func TestDarwinProtectedPathReview(t *testing.T) {
	for _,role:=range []Role{ControllerRole,AgentRole} {
		records:=syntheticProtectedPaths(role)
		got,err:=ReviewDarwinProtectedPaths(role,syntheticIdentities(),nil,testPathDigest,records)
		if err!=nil||got!=(ProtectedPathReview{LayoutConsistent:true}) {t.Fatal("unexpected review",got,err)}
		records[0],records[8]=records[8],records[0]
		got,err=ReviewDarwinProtectedPaths(role,syntheticIdentities(),nil,testPathDigest,records)
		if err!=nil||got!=(ProtectedPathReview{LayoutConsistent:true}) {t.Fatal("order changed review",got,err)}
	}
}

func TestDarwinProtectedPathDenials(t *testing.T) {
	for _,tc:=range []struct{name string; change func([]ProtectedPathEvidence)[]ProtectedPathEvidence}{
		{"missing ancestor",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{return r[1:]}},
		{"extra path",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{return append(r,r[0])}},
		{"duplicate path",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[1]=r[0];return r}},
		{"wrong namespace",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[5].Path="/tmp";return r}},
		{"noncanonical path",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[7].Path+="/../cifleet-controller";return r}},
		{"symlink ancestor",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[3].Kind="symlink";return r}},
		{"symlink binary",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[7].Kind="symlink";return r}},
		{"device binary",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[7].Kind="device";return r}},
		{"hardlinked binary",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[7].Links=2;return r}},
		{"zero links",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[0].Links=0;return r}},
		{"runner owned binary",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[7].UID=502;return r}},
		{"service owned binary",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[7].UID=401;return r}},
		{"admin group private path",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[6].GID=80;return r}},
		{"group writable ancestor",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[2].Mode=0775;return r}},
		{"world writable binary",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[7].Mode=0557;return r}},
		{"setuid binary",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[7].Mode=04555;return r}},
		{"missing executable permission",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[7].Mode=0444;return r}},
		{"ancestor ACL unknown or present",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[1].NoACL=false;return r}},
		{"binary ACL unknown or present",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[7].NoACL=false;return r}},
		{"unstable metadata",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[7].StableObservation=false;return r}},
		{"digest mismatch",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[7].SHA256=strings.Repeat("a",64);return r}},
		{"digest on directory",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[3].SHA256=testPathDigest;return r}},
		{"empty binary",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[7].Size=0;return r}},
		{"oversized binary",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[7].Size=(256<<20)+1;return r}},
		{"state owner wrong",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[8].UID=402;return r}},
		{"state group wrong",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[8].GID=20;return r}},
		{"state readable by others",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[8].Mode=0755;return r}},
		{"state ACL present",func(r []ProtectedPathEvidence)[]ProtectedPathEvidence{r[8].NoACL=false;return r}},
	}{
		t.Run(tc.name,func(t *testing.T){
			got,err:=ReviewDarwinProtectedPaths(ControllerRole,syntheticIdentities(),nil,testPathDigest,tc.change(syntheticProtectedPaths(ControllerRole)))
			if err!=ErrProtectedPathReview||got!=(ProtectedPathReview{}){t.Fatal("unsafe metadata accepted",got,err)}
		})
	}
}

func TestDarwinProtectedPathInvalidInputs(t *testing.T){
	for _,digest:=range []string{"",strings.Repeat("0",64),strings.Repeat("Z",64),strings.ToUpper(testPathDigest),testPathDigest[:63]} {
		got,err:=ReviewDarwinProtectedPaths(ControllerRole,syntheticIdentities(),nil,digest,syntheticProtectedPaths(ControllerRole))
		if err!=ErrProtectedPathReview||got!=(ProtectedPathReview{}){t.Fatal("invalid pin accepted")}
	}
	for _,role:=range []Role{RunnerRole,"unknown",AgentRole}{
		got,err:=ReviewDarwinProtectedPaths(role,syntheticIdentities(),nil,testPathDigest,syntheticProtectedPaths(ControllerRole))
		if err!=ErrProtectedPathReview||got!=(ProtectedPathReview{}){t.Fatal("wrong role accepted")}
	}
	identities:=syntheticIdentities()
	identities[1].UID=identities[0].UID
	got,err:=ReviewDarwinProtectedPaths(ControllerRole,identities,nil,testPathDigest,syntheticProtectedPaths(ControllerRole))
	if err!=ErrProtectedPathReview||got!=(ProtectedPathReview{}){t.Fatal("invalid identity accepted")}
}
