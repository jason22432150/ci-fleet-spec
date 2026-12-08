package service

import (
	"reflect"
	"strings"
	"testing"
)

func syntheticInstallPreviewInput() DarwinInstallPreviewInput {
	ancestors:=syntheticProtectedPaths(ControllerRole)[:4]
	ancestors=append(ancestors,ProtectedPathEvidence{Path:"/Library/LaunchDaemons",Kind:PathDirectory,Mode:0755,Links:2,NoACL:true,StableObservation:true})
	return DarwinInstallPreviewInput{
		Identities:syntheticIdentities(),
		Ancestors:ancestors,
		Slots:[]InstallSlotEvidence{
			{ProposedServiceBase,true},
			{"/Library/LaunchDaemons/com.cifleet.service-v1.controller.plist",true},
			{"/Library/LaunchDaemons/com.cifleet.service-v1.agent.plist",true},
		},
		Labels:[]LaunchLabelEvidence{
			{"com.cifleet.service-v1.controller",true,true},
			{"com.cifleet.service-v1.agent",true,true},
		},
		Pins:[]InstallRolePin{{ControllerRole,testPathDigest},{AgentRole,strings.Repeat("a",64)}},
	}
}

func TestDarwinInstallPreview(t *testing.T){
	in:=syntheticInstallPreviewInput()
	want:=DarwinInstallPreview{PreconditionsConsistent:true,Steps:[]InstallStep{
		InstallReviewAuthority,InstallRecheckPreconditions,InstallReserveNamespace,
		InstallStageFiles,InstallReviewStagedFiles,InstallReviewRegistration,
	}}
	got,err:=PreviewDarwinFreshInstall(in)
	if err!=nil||!reflect.DeepEqual(got,want){t.Fatal("unexpected preview",got,err)}
	// Output is freshly allocated; mutation must not alter later previews.
	got.Steps[0]="unsafe"
	in.Slots[0],in.Slots[2]=in.Slots[2],in.Slots[0]
	in.Pins[0],in.Pins[1]=in.Pins[1],in.Pins[0]
	got,err=PreviewDarwinFreshInstall(in)
	if err!=nil||!reflect.DeepEqual(got,want){t.Fatal("preview changed",got,err)}
}

func TestDarwinInstallPreviewDenials(t *testing.T){
	for _,tc:=range []struct{name string; change func(*DarwinInstallPreviewInput)}{
		{"identity conflict",func(in *DarwinInstallPreviewInput){in.Identities[1].UID=in.Identities[0].UID}},
		{"missing ancestor",func(in *DarwinInstallPreviewInput){in.Ancestors=in.Ancestors[:4]}},
		{"duplicate ancestor",func(in *DarwinInstallPreviewInput){in.Ancestors[4]=in.Ancestors[0]}},
		{"ancestor ACL",func(in *DarwinInstallPreviewInput){in.Ancestors[3].NoACL=false}},
		{"ancestor writable",func(in *DarwinInstallPreviewInput){in.Ancestors[4].Mode=0777}},
		{"ancestor symlink",func(in *DarwinInstallPreviewInput){in.Ancestors[4].Kind="symlink"}},
		{"ancestor owner",func(in *DarwinInstallPreviewInput){in.Ancestors[4].UID=502}},
		{"ancestor unstable",func(in *DarwinInstallPreviewInput){in.Ancestors[3].StableObservation=false}},
		{"missing slot",func(in *DarwinInstallPreviewInput){in.Slots=in.Slots[:2]}},
		{"extra slot",func(in *DarwinInstallPreviewInput){in.Slots=append(in.Slots,in.Slots[0])}},
		{"duplicate slot",func(in *DarwinInstallPreviewInput){in.Slots[1]=in.Slots[0]}},
		{"existing or unknown namespace",func(in *DarwinInstallPreviewInput){in.Slots[0].AbsenceObserved=false}},
		{"existing or unknown plist",func(in *DarwinInstallPreviewInput){in.Slots[1].AbsenceObserved=false}},
		{"p00 target",func(in *DarwinInstallPreviewInput){in.Slots[0].Path="/Library/Application Support/CI-Fleet/p00"}},
		{"wrong plist",func(in *DarwinInstallPreviewInput){in.Slots[1].Path="/Library/LaunchDaemons/other.plist"}},
		{"missing label",func(in *DarwinInstallPreviewInput){in.Labels=in.Labels[:1]}},
		{"registered label",func(in *DarwinInstallPreviewInput){in.Labels[0].UnregisteredObserved=false}},
		{"persisted override",func(in *DarwinInstallPreviewInput){in.Labels[1].NoOverrideObserved=false}},
		{"duplicate label",func(in *DarwinInstallPreviewInput){in.Labels[1]=in.Labels[0]}},
		{"wrong label",func(in *DarwinInstallPreviewInput){in.Labels[1].Label="com.cifleet.preview.agent"}},
		{"missing pin",func(in *DarwinInstallPreviewInput){in.Pins=in.Pins[:1]}},
		{"invalid pin",func(in *DarwinInstallPreviewInput){in.Pins[0].SHA256=""}},
		{"same digest",func(in *DarwinInstallPreviewInput){in.Pins[1].SHA256=in.Pins[0].SHA256}},
		{"duplicate role",func(in *DarwinInstallPreviewInput){in.Pins[1].Role=ControllerRole}},
		{"runner role",func(in *DarwinInstallPreviewInput){in.Pins[1].Role=RunnerRole}},
	}{
		t.Run(tc.name,func(t *testing.T){
			in:=syntheticInstallPreviewInput()
			tc.change(&in)
			got,err:=PreviewDarwinFreshInstall(in)
			if err!=ErrInstallPreview||!reflect.DeepEqual(got,DarwinInstallPreview{}){t.Fatal("unsafe preview",got,err)}
		})
	}
}
