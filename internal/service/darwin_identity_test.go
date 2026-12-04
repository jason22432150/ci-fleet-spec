package service

import (
	"errors"
	"testing"
)

func syntheticIdentities() []IdentityEvidence {
	return []IdentityEvidence{
		{Role:ControllerRole,Name:"_cifleetctl",UID:401,GID:401,Groups:[]uint32{401,410},LocalAccount:true,UniqueUID:true,UniquePrimaryGID:true,MembershipComplete:true,InteractiveLoginDisabled:true},
		{Role:AgentRole,Name:"_cifleetagent",UID:402,GID:402,Groups:[]uint32{402,420},LocalAccount:true,UniqueUID:true,UniquePrimaryGID:true,MembershipComplete:true,InteractiveLoginDisabled:true},
		{Role:RunnerRole,Name:"cifleet",UID:502,GID:20,Groups:[]uint32{20,12,61},LocalAccount:true,UniqueUID:true,UniquePrimaryGID:true,MembershipComplete:true},
	}
}

func TestDarwinIdentityReviewSyntheticOnly(t *testing.T) {
	records:=syntheticIdentities()
	want:=IdentityReview{SeparationConsistent:true}
	for _,order:=range [][]int{{0,1,2},{2,0,1},{1,2,0}}{
		got,err:=ReviewDarwinIdentities([]IdentityEvidence{records[order[0]],records[order[1]],records[order[2]]})
		if err!=nil||got!=want {t.Fatal("unexpected review",got,err)}
	}
}

func TestDarwinIdentityReviewDenials(t *testing.T) {
	for _,tc:=range []struct{name string; change func([]IdentityEvidence)[]IdentityEvidence}{
		{"missing role",func(r []IdentityEvidence)[]IdentityEvidence{return r[:2]}},
		{"duplicate role",func(r []IdentityEvidence)[]IdentityEvidence{r[2]=r[0];return r}},
		{"extra role",func(r []IdentityEvidence)[]IdentityEvidence{return append(r,r[0])}},
		{"unknown role",func(r []IdentityEvidence)[]IdentityEvidence{r[0].Role="root";return r}},
		{"wrong name",func(r []IdentityEvidence)[]IdentityEvidence{r[0].Name="cifleet";return r}},
		{"root uid",func(r []IdentityEvidence)[]IdentityEvidence{r[0].UID=0;return r}},
		{"root gid",func(r []IdentityEvidence)[]IdentityEvidence{r[0].GID=0;return r}},
		{"uid overflow",func(r []IdentityEvidence)[]IdentityEvidence{r[0].UID=4294967295;return r}},
		{"gid overflow",func(r []IdentityEvidence)[]IdentityEvidence{r[0].GID=4294967295;return r}},
		{"duplicate uid",func(r []IdentityEvidence)[]IdentityEvidence{r[1].UID=r[0].UID;return r}},
		{"duplicate gid",func(r []IdentityEvidence)[]IdentityEvidence{r[1].GID=r[0].GID;return r}},
		{"directory account",func(r []IdentityEvidence)[]IdentityEvidence{r[1].LocalAccount=false;return r}},
		{"uid alias",func(r []IdentityEvidence)[]IdentityEvidence{r[1].UniqueUID=false;return r}},
		{"gid alias",func(r []IdentityEvidence)[]IdentityEvidence{r[1].UniquePrimaryGID=false;return r}},
		{"unknown memberships",func(r []IdentityEvidence)[]IdentityEvidence{r[1].MembershipComplete=false;return r}},
		{"admin assertion",func(r []IdentityEvidence)[]IdentityEvidence{r[2].Admin=true;return r}},
		{"admin gid",func(r []IdentityEvidence)[]IdentityEvidence{r[1].Groups=append(r[1].Groups,80);return r}},
		{"wheel gid",func(r []IdentityEvidence)[]IdentityEvidence{r[1].Groups=append(r[1].Groups,0);return r}},
		{"interactive service",func(r []IdentityEvidence)[]IdentityEvidence{r[0].InteractiveLoginDisabled=false;return r}},
		{"missing primary gid",func(r []IdentityEvidence)[]IdentityEvidence{r[0].Groups=[]uint32{410};return r}},
		{"duplicate group",func(r []IdentityEvidence)[]IdentityEvidence{r[0].Groups=[]uint32{401,401};return r}},
		{"empty groups",func(r []IdentityEvidence)[]IdentityEvidence{r[0].Groups=nil;return r}},
		{"oversized groups",func(r []IdentityEvidence)[]IdentityEvidence{r[0].Groups=make([]uint32,257);return r}},
		{"shared service group",func(r []IdentityEvidence)[]IdentityEvidence{r[1].Groups=append(r[1].Groups,410);return r}},
		{"runner service group",func(r []IdentityEvidence)[]IdentityEvidence{r[2].Groups=append(r[2].Groups,402);return r}},
		{"shared everyone",func(r []IdentityEvidence)[]IdentityEvidence{r[0].Groups=append(r[0].Groups,12);return r}},
	}{
		t.Run(tc.name,func(t *testing.T){
			got,err:=ReviewDarwinIdentities(tc.change(syntheticIdentities()))
			if !errors.Is(err,ErrIdentityReview)||got!=(IdentityReview{}){t.Fatal("unsafe review",got,err)}
		})
	}
}

func TestDarwinIdentitySystemGroupReview(t *testing.T) {
	records:=syntheticIdentities()
	for i:=0;i<2;i++ {records[i].Groups=append(records[i].Groups,12,61)}
	evidence:=[]SharedSystemGroupEvidence{{Name:"everyone",GID:12},{Name:"localaccounts",GID:61}}
	if got,err:=ReviewDarwinIdentities(records);err!=ErrIdentityReview||got!=(IdentityReview{}){
		t.Fatal("strict policy weakened")
	}
	if got,err:=ReviewDarwinIdentitiesWithSystemGroups(records,evidence);err!=nil||got!=(IdentityReview{SeparationConsistent:true}){
		t.Fatal("asserted system group overlap not classified",got,err)
	}
	for _,tc:=range []struct{name string; evidence []SharedSystemGroupEvidence}{
		{"missing evidence",nil},
		{"partial evidence",evidence[:1]},
		{"wrong name",[]SharedSystemGroupEvidence{{Name:"staff",GID:12},evidence[1]}},
		{"wrong gid",[]SharedSystemGroupEvidence{{Name:"everyone",GID:20},evidence[1]}},
		{"duplicate mapping",[]SharedSystemGroupEvidence{evidence[0],evidence[0]}},
		{"arbitrary group",[]SharedSystemGroupEvidence{{Name:"private",GID:410}}},
		{"excess mappings",append(append([]SharedSystemGroupEvidence(nil),evidence...),evidence[0])},
	}{
		t.Run(tc.name,func(t *testing.T){
			got,err:=ReviewDarwinIdentitiesWithSystemGroups(records,tc.evidence)
			if err!=ErrIdentityReview||got!=(IdentityReview{}){t.Fatal("unsafe shared mapping",got,err)}
		})
	}
	for _,tc:=range []struct{name string; change func([]IdentityEvidence)}{
		{"private overlap",func(r []IdentityEvidence){r[2].Groups=append(r[2].Groups,410)}},
		{"staff overlap",func(r []IdentityEvidence){r[0].Groups=append(r[0].Groups,20)}},
		{"admin membership",func(r []IdentityEvidence){r[0].Groups=append(r[0].Groups,80)}},
		{"universal primary",func(r []IdentityEvidence){r[0].GID=12}},
		{"localaccounts primary",func(r []IdentityEvidence){r[1].GID=61}},
		{"incomplete membership",func(r []IdentityEvidence){r[1].MembershipComplete=false}},
	}{
		t.Run(tc.name,func(t *testing.T){
			r:=syntheticIdentities()
			for i:=0;i<2;i++ {r[i].Groups=append(r[i].Groups,12,61)}
			tc.change(r)
			got,err:=ReviewDarwinIdentitiesWithSystemGroups(r,evidence)
			if err!=ErrIdentityReview||got!=(IdentityReview{}){t.Fatal("unsafe role overlap",got,err)}
		})
	}
}
