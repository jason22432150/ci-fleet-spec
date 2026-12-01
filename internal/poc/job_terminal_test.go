package poc

import (
 "context"
 "encoding/base64"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "testing"
 "time"
)
const terminalLabel="ci-fleet-p00-job-0123456789abcdef01234567"
const terminalRunner="fleet-p00-jit-0123456789abcdef01234567"

func TestSandboxJobTerminal(t *testing.T){
 for _,tc:=range []struct{name,conclusion string;mutate func(map[string]any,map[string]any,int);total int;want bool}{
  {name:"success",conclusion:"success",total:1,want:true},
  {name:"failure",conclusion:"failure",total:1,want:true},
  {name:"cancelled",conclusion:"cancelled",total:1,want:true},
  {name:"timed out",conclusion:"timed_out",total:1,want:true},
  {name:"unknown conclusion",conclusion:"unknown",total:1},
  {name:"not terminal",conclusion:"success",total:1,mutate:func(r,j map[string]any,n int){r["status"]="in_progress"}},
  {name:"rerun",conclusion:"success",total:1,mutate:func(r,j map[string]any,n int){r["run_attempt"]=2}},
  {name:"rerun during read",conclusion:"success",total:1,mutate:func(r,j map[string]any,n int){if n>1{r["run_attempt"]=2}}},
  {name:"wrong job run",conclusion:"success",total:1,mutate:func(r,j map[string]any,n int){j["run_id"]=100}},
  {name:"wrong job commit",conclusion:"success",total:1,mutate:func(r,j map[string]any,n int){j["head_sha"]="other"}},
  {name:"wrong runner",conclusion:"success",total:1,mutate:func(r,j map[string]any,n int){j["runner_id"]=6}},
  {name:"wrong runner name",conclusion:"success",total:1,mutate:func(r,j map[string]any,n int){j["runner_name"]="other"}},
  {name:"wrong group",conclusion:"success",total:1,mutate:func(r,j map[string]any,n int){j["runner_group_id"]=2}},
  {name:"wrong label",conclusion:"success",total:1,mutate:func(r,j map[string]any,n int){j["labels"]=[]string{"ubuntu-latest"}}},
  {name:"job still running",conclusion:"success",total:1,mutate:func(r,j map[string]any,n int){j["status"]="in_progress"}},
  {name:"conclusion mismatch",conclusion:"success",total:1,mutate:func(r,j map[string]any,n int){j["conclusion"]="failure"}},
  {name:"missing completion",conclusion:"success",total:1,mutate:func(r,j map[string]any,n int){delete(j,"completed_at")}},
  {name:"extra jobs",conclusion:"success",total:2},
 }{t.Run(tc.name,func(t *testing.T){
  now:=time.Now()
  reads,jobs:=0,0
  s:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,req *http.Request){
   if req.Method!="GET" || req.Header.Get("Authorization")!="Bearer synthetic"{t.Error("non-read request")}
   run:=map[string]any{"id":99,"run_attempt":1,"event":"workflow_dispatch","head_branch":"main","head_sha":jobTestSHA,"path":jobWorkflowPath,"status":"completed","conclusion":tc.conclusion,"repository":json.RawMessage(jobTestRepo),"head_repository":json.RawMessage(jobTestRepo)}
   job:=map[string]any{"id":123,"run_id":99,"head_sha":jobTestSHA,"name":"native","status":"completed","conclusion":tc.conclusion,"started_at":now.Add(-2*time.Minute),"completed_at":now.Add(-time.Minute),"runner_id":5,"runner_name":terminalRunner,"runner_group_id":1,"labels":[]string{terminalLabel}}
   switch req.URL.Path{
   case "/installation/repositories":w.Write([]byte(`{"total_count":1,"repositories":[`+jobTestRepo+`]}`))
   case "/repos/"+AppSandboxName:w.Write([]byte(jobTestRepo))
   case "/repos/"+AppSandboxName+"/actions/runs/99":
    reads++;if tc.mutate!=nil{tc.mutate(run,job,reads)}
    json.NewEncoder(w).Encode(run)
   case "/repos/"+AppSandboxName+"/contents/"+jobWorkflowPath:
    if req.URL.Query().Get("ref")!=jobTestSHA{t.Error("nonimmutable content read")}
    json.NewEncoder(w).Encode(map[string]any{"type":"file","path":jobWorkflowPath,"encoding":"base64","size":4,"content":base64.StdEncoding.EncodeToString([]byte("test"))})
   case "/repos/"+AppSandboxName+"/actions/runs/99/attempts/1/jobs":
    jobs++;if tc.mutate!=nil{tc.mutate(run,job,reads)}
    if req.URL.Query().Get("per_page")!="2"{t.Error("unexpected page")}
    json.NewEncoder(w).Encode(map[string]any{"total_count":tc.total,"jobs":[]any{job}})
   default:t.Error("unexpected endpoint");w.WriteHeader(404)
   }
  }));defer s.Close()
  e,err:=readSandboxJobTerminal(context.Background(),s.Client(),s.URL,"synthetic",99,jobTestSHA,terminalLabel,5)
  if (err==nil)!=tc.want{t.Fatal("unexpected terminal result")}
  if tc.want && (reads!=2 || jobs!=1 || e.RESTJobID!=123 || e.RunnerID!=5 || e.RunnerName!=terminalRunner || e.Conclusion!=tc.conclusion || e.ObservedAt.IsZero() || string(e.Run.Workflow)!="test"){t.Fatal("incomplete terminal evidence")}
  if !tc.want && !e.ObservedAt.IsZero(){t.Fatal("failed evidence marked observed")}
 })}
}
