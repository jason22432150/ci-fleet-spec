package sdk

import (
 "encoding/json"
 "testing"
 "github.com/actions/scaleset"
)

func TestAdmissionWireProof(t *testing.T){
 j:=&scaleset.JobAvailable{JobMessageBase:eventBase(scaleset.MessageTypeJobAvailable)}
 for _,tc:=range []struct{name string;items []any;id,count int;want bool}{
 {"valid",[]any{j},1,1,true},
 {"unknown mixed",[]any{j,map[string]string{"messageType":"Unknown"}},1,1,false},
 {"duplicate",[]any{j,j},1,1,false},
 {"unknown only",[]any{map[string]string{"messageType":"Unknown"}},1,1,false},
 {"empty",[]any{},1,1,false},
 {"zero cursor",[]any{j},0,1,false},
 {"wrong count",[]any{j},1,2,false},
 }{t.Run(tc.name,func(t *testing.T){
 inner,_:=json.Marshal(tc.items)
 raw,_:=json.Marshal(jobEventBatch{MessageID:tc.id,MessageType:"RunnerScaleSetJobMessages",Body:string(inner),Statistics:&scaleset.RunnerScaleSetStatistic{TotalAvailableJobs:tc.count}})
 m,err:=decodeAdmissionWire(raw)
 if (err==nil)!=tc.want{t.Fatal("wire decision")}
 if tc.want && (m.MessageID!=1 || m.JobAvailableMessages[0].RunnerRequestID!=j.RunnerRequestID){t.Fatal("identity lost")}
 })}
}

func TestAdmissionStatisticsPresence(t *testing.T){
 for _,tc:=range []struct{name,key string;null bool}{
  {"missing zero","totalRunningJobs",false},
  {"null zero","totalIdleRunners",true},
  {"missing available","totalAvailableJobs",false},
 }{t.Run(tc.name,func(t *testing.T){
  var envelope map[string]any
  if json.Unmarshal(admissionTestWire(),&envelope)!=nil{t.Fatal("fixture")}
  stats:=envelope["statistics"].(map[string]any)
  if tc.null{stats[tc.key]=nil}else{delete(stats,tc.key)}
  raw,_:=json.Marshal(envelope)
  if _,err:=decodeAdmissionWire(raw);err==nil{t.Fatal("missing statistic accepted")}
 })}
}
