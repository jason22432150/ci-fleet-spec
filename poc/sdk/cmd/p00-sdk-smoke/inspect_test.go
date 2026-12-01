package main

import (
	"testing"
	"github.com/actions/scaleset"
)

func TestInspectListed(t *testing.T){
	name:="ci-fleet-p00-empty-cab3917b6c29694f9f944306"
	match:=scaleset.RunnerScaleSet{Name:name,ID:42,RunnerGroupID:1,Statistics:&scaleset.RunnerScaleSetStatistic{}}
	for _,tc:=range []struct{name string; sets []scaleset.RunnerScaleSet;found,zero,fail bool}{
		{"absent",nil,false,false,false},
		{"other",[]scaleset.RunnerScaleSet{{Name:"unrelated",ID:7}},false,false,false},
		{"found",[]scaleset.RunnerScaleSet{match},true,true,false},
		{"unknown statistics",[]scaleset.RunnerScaleSet{{Name:name,ID:42}},true,false,false},
		{"duplicate",[]scaleset.RunnerScaleSet{match,match},true,true,true},
	}{
		t.Run(tc.name,func(t *testing.T){e,err:=inspectListed(name,tc.sets);if (err!=nil)!=tc.fail || e.Found!=tc.found || e.StatisticsZero!=tc.zero{t.Fatal("unexpected inspect evidence")}})
	}
	if _,err:=inspectListed("unrelated",nil);err==nil{t.Fatal("invalid name accepted")}
}
