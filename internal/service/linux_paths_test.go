package service

import (
	"strings"
	"testing"
)

func syntheticLinuxProtectedPaths(role Role)[]LinuxProtectedPathEvidence{
	root:=ProposedLinuxServiceBase+"/"+string(role)
	uid:=uint32(401)
	if role==AgentRole{uid=402}
	paths:=[]string{"/","/opt","/opt/ci-fleet",ProposedLinuxServiceBase,root,root+"/bin",root+"/bin/cifleet-"+string(role),"/var","/var/lib","/var/lib/ci-fleet",ProposedLinuxStateBase,ProposedLinuxStateBase+"/"+string(role)}
	out:=make([]LinuxProtectedPathEvidence,0,len(paths))
	for _,path:=range paths{
		out=append(out,LinuxProtectedPathEvidence{
			ProtectedPathEvidence:ProtectedPathEvidence{Path:path,Kind:PathDirectory,Mode:0755,Links:2,NoACL:true,StableObservation:true},
			NoSymlinkTraversal:true,XattrReviewComplete:true,NoFileCapabilities:true,MountPolicyConsistent:true,
		})
	}
	out[6].Kind=PathRegular;out[6].Mode=0555;out[6].Links=1;out[6].Size=4096;out[6].SHA256=testPathDigest
	out[11].UID=uid;out[11].GID=uid;out[11].Mode=0700
	return out
}

func TestLinuxProtectedPathReview(t *testing.T){
	for _,role:=range []Role{ControllerRole,AgentRole}{
		t.Run(string(role),func(t *testing.T){
			paths:=syntheticLinuxProtectedPaths(role)
			for i,j:=0,len(paths)-1;i<j;i,j=i+1,j-1{paths[i],paths[j]=paths[j],paths[i]}
			got,err:=ReviewLinuxProtectedPaths(role,syntheticLinuxIdentities(),testPathDigest,paths)
			if err!=nil||got!=(ProtectedPathReview{LayoutConsistent:true}){t.Fatal("unexpected review",got,err)}
		})
	}
}

func TestLinuxProtectedPathReviewDenials(t *testing.T){
	for _,tc:=range []struct{name string;change func([]LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence}{
		{"missing ancestor",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{return p[1:]}},
		{"extra record",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{return append(p,p[0])}},
		{"duplicate path",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[1]=p[0];return p}},
		{"alternate path",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[6].Path="/tmp/cifleet-controller";return p}},
		{"noncanonical path",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[6].Path+="/../cifleet-controller";return p}},
		{"peer state",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[11].Path=ProposedLinuxStateBase+"/agent";return p}},
		{"nonroot parent",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[2].UID=401;return p}},
		{"nonroot group",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[2].GID=401;return p}},
		{"writable parent",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[2].Mode=0775;return p}},
		{"binary writable",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[6].Mode=0755;return p}},
		{"setuid",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[6].Mode=04555;return p}},
		{"hardlink",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[6].Links=2;return p}},
		{"zero links",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[0].Links=0;return p}},
		{"symlink",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[6].Kind="symlink";return p}},
		{"symlink ancestor",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[3].NoSymlinkTraversal=false;return p}},
		{"FIFO",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[6].Kind="fifo";return p}},
		{"ACL",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[11].NoACL=false;return p}},
		{"default ACL",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[10].NoACL=false;return p}},
		{"unstable",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[6].StableObservation=false;return p}},
		{"unknown xattr",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[6].XattrReviewComplete=false;return p}},
		{"file capability",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[6].NoFileCapabilities=false;return p}},
		{"mount unknown",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[1].MountPolicyConsistent=false;return p}},
		{"wrong digest",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[6].SHA256=strings.Repeat("a",64);return p}},
		{"directory digest",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[11].SHA256=testPathDigest;return p}},
		{"small binary",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[6].Size=255;return p}},
		{"oversize binary",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[6].Size=(256<<20)+1;return p}},
		{"negative size",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[11].Size=-1;return p}},
		{"wrong state UID",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[11].UID=402;return p}},
		{"wrong state GID",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[11].GID=402;return p}},
		{"public state",func(p []LinuxProtectedPathEvidence)[]LinuxProtectedPathEvidence{p[11].Mode=0755;return p}},
	}{
		t.Run(tc.name,func(t *testing.T){
			got,err:=ReviewLinuxProtectedPaths(ControllerRole,syntheticLinuxIdentities(),testPathDigest,tc.change(syntheticLinuxProtectedPaths(ControllerRole)))
			if err!=ErrProtectedPathReview||got!=(ProtectedPathReview{}){t.Fatal("unsafe layout accepted")}
		})
	}
}

func TestLinuxProtectedPathReviewInputDenials(t *testing.T){
	for _,pin:=range []string{"","invalid",strings.Repeat("0",64),strings.Repeat("A",64)}{
		if got,err:=ReviewLinuxProtectedPaths(ControllerRole,syntheticLinuxIdentities(),pin,syntheticLinuxProtectedPaths(ControllerRole));err!=ErrProtectedPathReview||got!=(ProtectedPathReview{}){t.Fatal("bad pin accepted")}
	}
	if got,err:=ReviewLinuxProtectedPaths(RunnerRole,syntheticLinuxIdentities(),testPathDigest,syntheticLinuxProtectedPaths(ControllerRole));err!=ErrProtectedPathReview||got!=(ProtectedPathReview{}){t.Fatal("runner role accepted")}
	in:=syntheticLinuxIdentities();in[1].UID=in[0].UID
	if got,err:=ReviewLinuxProtectedPaths(ControllerRole,in,testPathDigest,syntheticLinuxProtectedPaths(ControllerRole));err!=ErrProtectedPathReview||got!=(ProtectedPathReview{}){t.Fatal("bad identity accepted")}
}
