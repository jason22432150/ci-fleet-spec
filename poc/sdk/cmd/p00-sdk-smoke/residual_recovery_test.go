package main

import (
 "context"
 "errors"
 "net/http"
 "testing"

 "github.com/actions/scaleset"
)
type residualFake struct{
 fakeJIT
 retainStats bool
}
func(f *residualFake)RemoveRunner(ctx context.Context,id int64)error{
 if id!=residualRunnerID{return errors.New("wrong runner")}
 if err:=f.fakeJIT.RemoveRunner(ctx,id);err!=nil{return err}
 if !f.retainStats{f.set.Statistics=&scaleset.RunnerScaleSetStatistic{}}
 return nil
}
func TestResidualRecovery(t *testing.T){
 for _,tc:=range []struct{name string;busy,online,unknown,wrong,assigned,removeFail,retainStats,scopeFail,deleteFail bool;runnerDeletes,setDeletes int;want bool}{
  {name:"success",runnerDeletes:1,setDeletes:1,want:true},
  {name:"busy",busy:true},
  {name:"online",online:true},
  {name:"unknown busy",unknown:true},
  {name:"wrong identity",wrong:true},
  {name:"assigned job",assigned:true},
  {name:"ambiguous runner removal",removeFail:true,runnerDeletes:1},
  {name:"remaining statistics",retainStats:true,runnerDeletes:1},
  {name:"scope changed",scopeFail:true},
  {name:"ambiguous set removal",deleteFail:true,runnerDeletes:1,setDeletes:1},
 }{t.Run(tc.name,func(t *testing.T){
  f:=&residualFake{retainStats:tc.retainStats}
  f.set=&scaleset.RunnerScaleSet{ID:residualSetID,Name:residualSetName,RunnerGroupID:1,Statistics:&scaleset.RunnerScaleSetStatistic{TotalRegisteredRunners:1,TotalIdleRunners:1}}
  f.runner=&scaleset.RunnerReference{ID:residualRunnerID,Name:residualRunnerName,RunnerScaleSetID:residualSetID}
  if tc.wrong{f.runner.RunnerScaleSetID=99}
  if tc.assigned{f.set.Statistics.TotalAssignedJobs=1}
  f.removeErr=tc.removeFail
  f.deleteFail=tc.deleteFail
  checks:=0
  e,err:=recoverResidual(context.Background(),f,func(context.Context)error{checks++;if tc.scopeFail && checks==2{return errors.New("scope changed")};return nil},func(context.Context,int)(restRunnerState,error){
   s:=restRunnerState{ID:residualRunnerID,Name:residualRunnerName,Status:"offline",Busy:&tc.busy}
   if tc.online{s.Status="online"}
   if tc.unknown{s.Busy=nil}
   return s,nil
  },func(){},func(){})
  if (err==nil)!=tc.want || e.SetAbsent!=tc.want || f.removed!=tc.runnerDeletes || f.deletes!=tc.setDeletes || f.creates!=0 || f.generated!=0{t.Fatal("unexpected recovery outcome")}
 })}
}
func TestResidualTransport(t *testing.T){
 g:=&residualTransport{base:smokeTransport{repo:"jason22432150/ci-fleet-sandbox"}}
 host:="https://test.actions.githubusercontent.com"
 q:="?api-version=6.0-preview"
 check:=func(method,path string,want bool){
  req,err:=http.NewRequest(method,host+path,nil)
  if err!=nil || g.permits(req)!=want{t.Fatalf("unexpected permission %s %s",method,path)}
 }
 check("GET",setSuffix+"/5"+q,true)
 check("GET",runnerSuffix+"/3"+q,true)
 check("GET",runnerSuffix+q+"&agentName="+residualRunnerName,true)
 check("GET",setSuffix+"/6"+q,false)
 check("POST",setSuffix+q,false)
 check("POST",setSuffix+"/5/generatejitconfig"+q,false)
 check("POST",setSuffix+"/5/sessions"+q,false)
 check("DELETE",runnerSuffix+"/3"+q,false)
 check("DELETE",setSuffix+"/5"+q,false)
 g.allowRunner()
 check("DELETE",runnerSuffix+"/4"+q,false)
 check("DELETE",runnerSuffix+"/3"+q,true)
 check("DELETE",runnerSuffix+"/3"+q,false)
 check("DELETE",setSuffix+"/5"+q,false)
 g.allowSet()
 check("DELETE",setSuffix+"/6"+q,false)
 check("DELETE",setSuffix+"/5"+q,true)
 check("DELETE",setSuffix+"/5"+q,false)
}

func TestSecondResidualTransport(t *testing.T){
 g:=&residualTransport{target:secondResidual(),base:smokeTransport{repo:"jason22432150/ci-fleet-sandbox"}}
 q:="?api-version=6.0-preview"
 check:=func(method,path string,want bool){
  req,err:=http.NewRequest(method,"https://test.actions.githubusercontent.com"+path,nil)
  if err!=nil || g.permits(req)!=want{t.Fatal("second incident permission mismatch")}
 }
 check("GET",runnerSuffix+"/3"+q,false)
 check("GET",setSuffix+"/5"+q,false)
 check("GET",runnerSuffix+"/4"+q,true)
 check("GET",setSuffix+"/6"+q,true)
 g.allowRunner()
 check("DELETE",runnerSuffix+"/3"+q,false)
 check("DELETE",runnerSuffix+"/4"+q,true)
 check("DELETE",runnerSuffix+"/4"+q,false)
 g.allowSet()
 check("DELETE",setSuffix+"/5"+q,false)
 check("DELETE",setSuffix+"/6"+q,true)
}
type secondResidualFake struct{fakeJIT}
func(f *secondResidualFake)RemoveRunner(ctx context.Context,id int64)error{
 if id!=4{return errors.New("wrong runner")}
 if err:=f.fakeJIT.RemoveRunner(ctx,id);err!=nil{return err}
 f.set.Statistics=&scaleset.RunnerScaleSetStatistic{}
 return nil
}
func TestSecondResidualRecovery(t *testing.T){
 target:=secondResidual()
 f:=&secondResidualFake{}
 f.set=&scaleset.RunnerScaleSet{ID:target.setID,Name:target.setName,RunnerGroupID:1,Statistics:&scaleset.RunnerScaleSetStatistic{TotalRegisteredRunners:1,TotalIdleRunners:1}}
 f.runner=&scaleset.RunnerReference{ID:target.runnerID,Name:target.runnerName,RunnerScaleSetID:target.setID}
 busy:=false
 e,err:=recoverResidualTarget(context.Background(),f,target,func(context.Context)error{return nil},func(context.Context,int)(restRunnerState,error){return restRunnerState{ID:target.runnerID,Name:target.runnerName,Status:"offline",Busy:&busy},nil},func(){},func(){})
 if err!=nil || !e.SetAbsent || e.RunnerID!=4 || e.SetID!=6 || f.removed!=1 || f.deletes!=1{t.Fatal("second recovery failed")}
 if _,err:=recoverResidualTarget(context.Background(),f,residualTarget{setID:7,runnerID:8},func(context.Context)error{return nil},nil,func(){},func(){});err==nil{t.Fatal("unapproved target accepted")}
}
