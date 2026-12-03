package poc

import (
 "strings"
 "testing"
)

func TestNativeJITRunnerSettingsReview(t *testing.T){
 b:=NativeJobBinding{RepositoryID:appSandboxID,SetID:7,RunID:99,RequestID:42,RunnerID:5,
  Label:"ci-fleet-p00-job-0123456789abcdef01234567",Commit:jobTestSHA,
  Stage:"p00-job-stage.Abc12345",ListenerSHA:strings.Repeat("a",64)}
 const good=`{"AgentId":5,"AgentName":"fleet-p00-jit-0123456789abcdef01234567","PoolId":12,"WorkFolder":"_work","Ephemeral":true,"DisableUpdate":true}`
 for _,tc:=range []struct{name,raw string;pool int32;ok bool}{
  {"valid",good,12,true},
  {"BOM","\ufeff"+good,12,true},
  {"zero pool explicit",strings.Replace(good,`"PoolId":12`,`"PoolId":0`,1),0,true},
  {"missing default pool",strings.Replace(good,`"PoolId":12,`,"",1),0,false},
  {"wrong runner",strings.Replace(good,`"AgentId":5`,`"AgentId":6`,1),12,false},
  {"wrong name",strings.Replace(good,"fleet-p00-jit-","other-",1),12,false},
  {"wrong pool",good,13,false},
  {"set is not pool",good,7,false},
  {"negative pool",good,-1,false},
  {"agent string",strings.Replace(good,`"AgentId":5`,`"AgentId":"5"`,1),12,false},
  {"pool float",strings.Replace(good,`"PoolId":12`,`"PoolId":12.0`,1),12,false},
  {"null name",strings.Replace(good,`"fleet-p00-jit-0123456789abcdef01234567"`,"null",1),12,false},
  {"not ephemeral",strings.Replace(good,`"Ephemeral":true`,`"Ephemeral":false`,1),12,false},
  {"update enabled",strings.Replace(good,`"DisableUpdate":true`,`"DisableUpdate":false`,1),12,false},
  {"unsafe work",strings.Replace(good,"_work","../outside",1),12,false},
  {"case alias",strings.Replace(good,"AgentId","agentid",1),12,false},
  {"duplicate",strings.Replace(good,`"AgentId":5`,`"AgentId":5,"agentid":6`,1),12,false},
  {"trailing object",good+"{}",12,false},
  {"oversized",strings.Repeat(" ",65537),12,false},
  {"empty","",12,false},
 }{t.Run(tc.name,func(t *testing.T){
  err:=reviewNativeJITRunnerSettings([]byte(tc.raw),b,tc.pool)
  if (err==nil)!=tc.ok{t.Fatal("unexpected offline settings review")}
  if err!=nil&&err.Error()!="native JIT settings identity not verified"{t.Fatal("unsafe diagnostic")}
 })}
 invalid:=b;invalid.RepositoryID++
 if reviewNativeJITRunnerSettings([]byte(good),invalid,12)==nil{t.Fatal("invalid binding accepted")}
}
