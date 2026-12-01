package main

import (
 "strings"
 "context"
 "errors"
 "github.com/actions/scaleset"
 "testing"
)

func TestIdleNativeGuards(t *testing.T){
 if !idleHelperPath.MatchString("/Users/cifleet/p00-runner.upu5uycy/p00-native-idle-v3") || idleHelperPath.MatchString("/Users/user/p00-native-idle-v3") || idleHelperPath.MatchString("/Users/cifleet/p00-runner.upu5uycy/../p00-native-idle-v3"){t.Fatal("helper path guard")}
 for _,v:=range []string{"","a\n","a b",strings.Repeat("x",65537)}{if validIdleConfig(v){t.Fatal("bad frame accepted")}}
 if !validIdleConfig("YWJjZA=="){t.Fatal("valid opaque frame rejected")}
 if !idleExitVerified([]byte(`{"protocol":"stop-v3","stop_signal":"SIGINT","reason":"stop_frame","exit_code":0,"forced":false,"started":true,"stop_requested":true,"exited":true,"exit_zero":true}`)){t.Fatal("valid exit rejected")}
 for _,v:=range []string{`{}`,`{"started":true,"stop_requested":true,"exited":true,"exit_zero":false}`,"invalid"}{if idleExitVerified([]byte(v)){t.Fatal("incomplete exit accepted")}}
 busy:=false
 s:=restRunnerState{ID:5,Name:"test",Status:"online",Busy:&busy}
 if !onlineIdle(s,5,"test") || onlineIdle(s,6,"test"){t.Fatal("online identity guard")}
 busy=true
 if onlineIdle(s,5,"test"){t.Fatal("busy accepted")}
 s.Busy=nil
 if onlineIdle(s,5,"test"){t.Fatal("unknown busy accepted")}
}

func TestIdleJITHookCleanupGuard(t *testing.T){
 for _,tc:=range []struct{name string;hookErr,incomplete,busyAfter bool;want bool}{
  {"success",false,false,false,true},
  {"hook failure",true,false,false,false},
  {"incomplete evidence",false,true,false,false},
  {"busy after exit",false,false,true,false},
 }{
  t.Run(tc.name,func(t *testing.T){
   f:=&fakeJIT{}
   f.set=&scaleset.RunnerScaleSet{ID:42,Name:"test-set",RunnerGroupID:1,Statistics:&scaleset.RunnerScaleSetStatistic{}}
   var e jitEvidence
   launched:=false
   err:=exerciseJITWithHook(context.Background(),f,"test-set","test-runner",42,func(int){},func(context.Context)error{return nil},func(context.Context,int)(restRunnerState,error){
    busy:=launched && tc.busyAfter
    return restRunnerState{ID:19,Name:"test-runner",Status:"offline",Busy:&busy},nil
   },&e,func(_ context.Context,config string,id int,name string,e *jitEvidence)error{
    if config!="not-a-real-secret" || id!=19 || name!="test-runner"{t.Fatal("unexpected handoff identity")}
    launched=true
    if tc.hookErr{return errors.New("synthetic failure")}
    e.NativeOnline=true
    e.NativeExited=!tc.incomplete
    return nil
   })
   if !launched || (err==nil)!=tc.want || (f.removed==1)!=tc.want{t.Fatal("unsafe cleanup outcome")}
  })
 }
}

func TestIdleStopEvidenceV2(t *testing.T){
 for _,s:=range []string{
  `{"started":true,"stop_requested":true,"exited":true,"exit_zero":true}`,
  `{"protocol":"stop-v3","stop_signal":"SIGINT","reason":"invalid_control","exit_code":0,"started":true,"stop_requested":true,"exited":true,"exit_zero":true}`,
  `{"protocol":"stop-v3","stop_signal":"SIGINT","reason":"stop_frame","exit_code":0,"forced":true,"started":true,"stop_requested":true,"exited":true,"exit_zero":true}`,
  `{"protocol":"stop-v3","stop_signal":"SIGINT","reason":"stop_frame","exit_code":1,"started":true,"stop_requested":true,"exited":true,"exit_zero":true}`,
 }{if idleExitVerified([]byte(s)){t.Fatal("unsafe stop accepted")}}
 err:=idleStopFailure([]byte(`{"protocol":"stop-v3","stop_signal":"SIGINT","reason":"secret-value","exit_code":1,"exited":true}`),errors.New("secret-error"))
 if strings.Contains(err.Error(),"secret") || !strings.Contains(err.Error(),"reason=unknown"){t.Fatal("unsafe diagnostic")}
}

func TestIdleStopEvidenceV3(t *testing.T){
 for _,s:=range []string{
  `{"protocol":"stop-v2","reason":"stop_frame","exit_code":0,"forced":false,"started":true,"stop_requested":true,"exited":true,"exit_zero":true}`,
  `{"protocol":"stop-v3","stop_signal":"SIGTERM","reason":"stop_frame","exit_code":0,"forced":false,"started":true,"stop_requested":true,"exited":true,"exit_zero":true}`,
  `{"protocol":"stop-v3","stop_signal":"SIGINT","reason":"stop_frame","exit_code":143,"forced":false,"started":true,"stop_requested":true,"exited":true,"exit_zero":false}`,
  `{"protocol":"stop-v3","stop_signal":"SIGINT","reason":"stop_frame","exit_code":130,"forced":false,"started":true,"stop_requested":true,"exited":true,"exit_zero":false}`,
 }{if idleExitVerified([]byte(s)){t.Fatal("unconfirmed termination accepted as graceful")}}
}
