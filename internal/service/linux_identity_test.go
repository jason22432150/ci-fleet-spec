package service

import "testing"

func syntheticLinuxIdentities()[]LinuxIdentityEvidence{
	out:=make([]LinuxIdentityEvidence,0,2)
	for i,role:=range []Role{ControllerRole,AgentRole}{
		name:="cifleetctl"
		if role==AgentRole{name="cifleetagent"}
		id:=uint32(401+i)
		out=append(out,LinuxIdentityEvidence{
			Role:role,Name:name,GroupName:name,UID:id,GID:id,Groups:[]uint32{id},
			LocalAccount:true,UniqueUID:true,UniquePrimaryGID:true,NameMappingComplete:true,
			MembershipComplete:true,PrivateGroupMembersOnly:true,InteractiveLoginDisabled:true,
			PasswordLocked:true,PrivilegeReviewComplete:true,
		})
	}
	return out
}

func TestLinuxIdentityReview(t *testing.T){
	for _,reverse:=range []bool{false,true}{
		in:=syntheticLinuxIdentities()
		if reverse{in[0],in[1]=in[1],in[0]}
		got,err:=ReviewLinuxIdentities(in)
		if err!=nil||got!=(IdentityReview{SeparationConsistent:true}){t.Fatal("unexpected review",got,err)}
	}
	// UID and GID are distinct namespaces; matching numeric user/group
	// IDs are normal, and arbitrary nonzero private IDs may differ.
	in:=syntheticLinuxIdentities()
	in[0].GID=501
	in[0].Groups=[]uint32{501}
	if got,err:=ReviewLinuxIdentities(in);err!=nil||got!=(IdentityReview{SeparationConsistent:true}){t.Fatal("private group rejected")}
}

func TestLinuxIdentityReviewDenials(t *testing.T){
	for _,tc:=range []struct{name string;mutate func([]LinuxIdentityEvidence)[]LinuxIdentityEvidence}{
		{"missing role",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{return in[:1]}},
		{"extra role",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{return append(in,in[0])}},
		{"duplicate role",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[1].Role=ControllerRole;return in}},
		{"runner role",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[1].Role=RunnerRole;return in}},
		{"wrong name",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].Name="_cifleetctl";return in}},
		{"wrong group",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].GroupName="docker";return in}},
		{"root UID",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].UID=0;return in}},
		{"root GID",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].GID=0;in[0].Groups=[]uint32{0};return in}},
		{"UID range",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].UID=4294967295;return in}},
		{"GID range",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].GID=4294967295;in[0].Groups=[]uint32{4294967295};return in}},
		{"overflow UID",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].UID=65534;return in}},
		{"overflow GID",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].GID=65534;in[0].Groups=[]uint32{65534};return in}},
		{"shared UID",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[1].UID=in[0].UID;return in}},
		{"shared GID",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[1].GID=in[0].GID;in[1].Groups=[]uint32{in[0].GID};return in}},
		{"nonlocal",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].LocalAccount=false;return in}},
		{"ambiguous UID",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].UniqueUID=false;return in}},
		{"ambiguous GID",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].UniquePrimaryGID=false;return in}},
		{"incomplete name mapping",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].NameMappingComplete=false;return in}},
		{"incomplete memberships",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].MembershipComplete=false;return in}},
		{"other group members",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].PrivateGroupMembersOnly=false;return in}},
		{"interactive",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].InteractiveLoginDisabled=false;return in}},
		{"password unlocked",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].PasswordLocked=false;return in}},
		{"privilege unknown",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].PrivilegeReviewComplete=false;return in}},
		{"privileged",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].PrivilegedAccessObserved=true;return in}},
		{"empty groups",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].Groups=nil;return in}},
		{"missing primary",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].Groups=[]uint32{900};return in}},
		{"duplicate primary",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].Groups=append(in[0].Groups,in[0].GID);return in}},
		{"extra group",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].Groups=append(in[0].Groups,900);return in}},
		{"peer group",func(in []LinuxIdentityEvidence)[]LinuxIdentityEvidence{in[0].Groups=append(in[0].Groups,in[1].GID);return in}},
	}{
		t.Run(tc.name,func(t *testing.T){
			got,err:=ReviewLinuxIdentities(tc.mutate(syntheticLinuxIdentities()))
			if err!=ErrIdentityReview||got!=(IdentityReview{}){t.Fatal("unsafe identity accepted")}
		})
	}
}
