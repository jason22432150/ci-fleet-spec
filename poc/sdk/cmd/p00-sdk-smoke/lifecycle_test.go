package main

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/actions/scaleset"
)

type fakeLifecycle struct{
	set *scaleset.RunnerScaleSet
	collision,busy,unknown,createFail,deleteFail bool
	creates,deletes int
}
func(f *fakeLifecycle)ListRunnerScaleSets(context.Context,int)([]scaleset.RunnerScaleSet,error){
	if f.collision{return []scaleset.RunnerScaleSet{{Name:"test-set",ID:88}},nil}
	if f.set!=nil{return []scaleset.RunnerScaleSet{*f.set},nil}
	return nil,nil
}
func(f *fakeLifecycle)CreateRunnerScaleSet(_ context.Context,s *scaleset.RunnerScaleSet)(*scaleset.RunnerScaleSet,error){
	f.creates++
	if f.createFail{return nil,errors.New("ambiguous")}
	s.ID=42
	if !f.unknown{s.Statistics=&scaleset.RunnerScaleSetStatistic{}}
	if f.busy{s.Statistics.TotalBusyRunners=1}
	f.set=s
	return s,nil
}
func(f *fakeLifecycle)GetRunnerScaleSetByID(context.Context,int)(*scaleset.RunnerScaleSet,error){return f.set,nil}
func(f *fakeLifecycle)DeleteRunnerScaleSet(context.Context,int)error{
	f.deletes++
	if f.deleteFail{return errors.New("ambiguous")}
	f.set=nil
	return nil
}
func TestEmptyLifecycle(t *testing.T){
	for _,tc:=range []struct{name string;f fakeLifecycle;want bool;deletes int}{
		{"success",fakeLifecycle{},true,1},
		{"collision",fakeLifecycle{collision:true},false,0},
		{"busy",fakeLifecycle{busy:true},false,0},
		{"unknown",fakeLifecycle{unknown:true},false,0},
		{"ambiguous create",fakeLifecycle{createFail:true},false,0},
		{"ambiguous delete",fakeLifecycle{deleteFail:true},false,1},
	}{
		t.Run(tc.name,func(t *testing.T){
			e,err:=exerciseLifecycle(context.Background(),&tc.f,"test-set",func(int){},func(context.Context)error{return nil})
			if (err==nil)!=tc.want || e.AbsentAfterDelete!=tc.want || tc.f.deletes!=tc.deletes{t.Fatal("unexpected lifecycle outcome")}
		})
	}
}
func TestLifecycleTransport(t *testing.T){
	g:=&lifecycleTransport{base:smokeTransport{repo:"jason22432150/ci-fleet-sandbox"}}
	base:="https://test.actions.githubusercontent.com"+setSuffix
	version:="?api-version=6.0-preview"
	check:=func(method,url string,want bool){
		req,err:=http.NewRequest(method,url,nil)
		if err!=nil || g.permits(req)!=want{t.Fatalf("unexpected permission for %s %s",method,url)}
	}
	check("DELETE",base+"/42"+version,false)
	check("POST",base,false)
	check("POST",base+"?api-version=6.0-preview&extra=x",false)
	check("POST",base+"?api-version=6.0-preview&api-version=6.0-preview",false)
	check("POST",base+"?api-version=7.0",false)
	check("POST",base+version,true)
	check("POST",base+version,false)
	g.setID(42)
	check("GET",base+"/42"+version,true)
	check("DELETE",base+"/43"+version,false)
	check("POST",base+"/42/sessions"+version,false)
	check("POST",base+"/42/generatejitconfig"+version,false)
	check("DELETE",base+"/42"+version,true)
	check("DELETE",base+"/42",false)
}
