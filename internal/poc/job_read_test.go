package poc
import(
 "context"
 "encoding/base64"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
 "time"
)
const jobTestSHA="0123456789abcdef0123456789abcdef01234567"
const jobTestRepo=`{"id":1478892166,"full_name":"jason22432150/ci-fleet-sandbox","private":true,"visibility":"private","fork":false,"archived":false,"disabled":false}`
func TestJobReadTokenScope(t *testing.T){
 for _,tc:=range []struct{name,installed,returned string;extra,want bool;posts int}{
  {"read","read","read",false,true,1},
  {"installed write narrowed","write","read",false,true,1},
  {"missing","", "read",false,false,0},
  {"unexpected write","write","write",false,false,1},
  {"extra admin","read","read",true,false,1},
 }{t.Run(tc.name,func(t *testing.T){
  now:=time.Now();posts:=0
  s:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   switch r.URL.Path{
   case "/repos/"+AppSandboxName+"/installation":
    json.NewEncoder(w).Encode(map[string]any{"id":9,"repository_selection":"selected","account":map[string]string{"login":"jason22432150"},"permissions":map[string]string{"actions":tc.installed,"contents":"read","administration":"write"}})
   case "/app/installations/9/access_tokens":
    posts++
    var q struct{IDs []int64 `json:"repository_ids"`;Permissions map[string]string}
    if r.Method!="POST" || json.NewDecoder(r.Body).Decode(&q)!=nil || len(q.IDs)!=1 || q.IDs[0]!=appSandboxID || len(q.Permissions)!=2 || q.Permissions["actions"]!="read" || q.Permissions["contents"]!="read"{t.Error("unsafe exchange")}
    perms:=map[string]string{"actions":tc.returned,"contents":"read","metadata":"read"};if tc.extra{perms["administration"]="write"}
    w.WriteHeader(201);json.NewEncoder(w).Encode(map[string]any{"token":"synthetic","expires_at":now.Add(time.Hour),"permissions":perms})
   case "/installation/repositories":w.Write([]byte(`{"total_count":1,"repositories":[`+jobTestRepo+`]}`))
   case "/repos/"+AppSandboxName:w.Write([]byte(jobTestRepo))
   default:t.Error("unexpected endpoint");w.WriteHeader(404)
   }
  }));defer s.Close()
  called:=false
  _,err:=checkAppScopeWithPermission(context.Background(),s.Client(),s.URL,"fake-jwt",now,"job-read",func(token string)error{called=true;return nil})
  if (err==nil)!=tc.want || called!=tc.want || posts!=tc.posts{t.Fatal("unexpected exchange")}
 })}
}
func TestJobReadREST(t *testing.T){
 for _,tc:=range []struct{name string;run,wrongSHA,badContent,badList,wrongRun bool;want bool}{
  {name:"permission probe",want:true},
  {name:"bad list",badList:true},
  {name:"bad content",badContent:true},
  {name:"immutable run",run:true,want:true},
  {name:"wrong sha",run:true,wrongSHA:true},
  {name:"wrong run",run:true,wrongRun:true},
 }{t.Run(tc.name,func(t *testing.T){
  contentReads:=0
  s:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   if r.Method!="GET" || r.Header.Get("Authorization")!="Bearer synthetic"{t.Error("unexpected request")}
   switch r.URL.Path{
   case "/installation/repositories":w.Write([]byte(`{"total_count":1,"repositories":[`+jobTestRepo+`]}`))
   case "/repos/"+AppSandboxName:w.Write([]byte(jobTestRepo))
   case "/repos/"+AppSandboxName+"/actions/runs":
    if tc.badList{w.Write([]byte(`{"total_count":null,"workflow_runs":[]}`))}else{w.Write([]byte(`{"total_count":0,"workflow_runs":[]}`))}
   case "/repos/"+AppSandboxName+"/actions/workflows":w.Write([]byte(`{"total_count":0,"workflows":[]}`))
   case "/repos/"+AppSandboxName+"/actions/runs/99":
    sha:=jobTestSHA;if tc.wrongSHA{sha=strings.Repeat("a",40)}
    id:=99;if tc.wrongRun{id=100}
    json.NewEncoder(w).Encode(map[string]any{"id":id,"run_attempt":1,"event":"workflow_dispatch","head_branch":"main","head_sha":sha,"path":jobWorkflowPath,"status":"queued","repository":json.RawMessage(jobTestRepo),"head_repository":json.RawMessage(jobTestRepo)})
   case "/repos/"+AppSandboxName+"/contents/README.md","/repos/"+AppSandboxName+"/contents/"+jobWorkflowPath:
    contentReads++
    if r.URL.Query().Get("ref")!=jobTestSHA{t.Error("mutable ref")}
    path:=strings.TrimPrefix(r.URL.Path,"/repos/"+AppSandboxName+"/contents/")
    if tc.badContent{path="other"}
    json.NewEncoder(w).Encode(map[string]any{"type":"file","path":path,"encoding":"base64","size":4,"content":base64.StdEncoding.EncodeToString([]byte("test"))})
   default:t.Error("unexpected endpoint");w.WriteHeader(404)
   }
  }));defer s.Close()
  if tc.run{
   e,err:=readSandboxJobRun(context.Background(),s.Client(),s.URL,"synthetic",99,jobTestSHA)
   if (err==nil)!=tc.want || (tc.want && (e.RunID!=99 || string(e.Workflow)!="test")){t.Fatal("unexpected run evidence")}
   if !tc.want && contentReads!=0{t.Fatal("read content before provenance")}
  }else{
   e,err:=checkSandboxJobRead(context.Background(),s.Client(),s.URL,"synthetic",jobTestSHA)
   if (err==nil)!=tc.want || (tc.want && (!e.RunsRead || !e.WorkflowsRead || !e.ContentsRead || !e.NoRuns || !e.NoWorkflows)){t.Fatal("unexpected read evidence")}
  }
 })}
}
