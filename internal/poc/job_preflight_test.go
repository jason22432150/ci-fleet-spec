package poc

import (
 "context"
 "encoding/base64"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
)

func TestSandboxDispatchPreflight(t *testing.T){
 for _,tc:=range []struct{name string;want bool;calls int}{
  {"success",true,9},
  {"shared token",false,0},
  {"bad sha",false,0},
  {"write scope multiple",false,1},
  {"write scope replaced repository",false,1},
  {"read scope public",false,3},
  {"metadata id changed",false,4},
  {"main changed",false,5},
  {"wrong ref",false,5},
  {"wrong object type",false,5},
  {"inactive workflow",false,6},
  {"wrong workflow path",false,6},
  {"workflow ID changed",false,7},
  {"content missing",false,8},
  {"content invalid",false,8},
  {"main race",false,9},
  {"redirect denied",false,5},
 }{t.Run(tc.name,func(t *testing.T){
  calls,heads:=0,0
  s:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   calls++
   auth:=r.Header.Get("Authorization")
   if r.Method!="GET" || (auth!="Bearer write-token" && auth!="Bearer read-token"){t.Error("unexpected request")}
   write:=auth=="Bearer write-token"
   // The write token is used only for scope and Actions workflow metadata.
   if write && r.URL.Path!="/installation/repositories" && r.URL.Path!="/repos/"+AppSandboxName && r.URL.Path!="/repos/"+AppSandboxName+"/actions/workflows/p00-job.yml"{t.Error("write token used for content or ref")}
   prefix:="/repos/"+AppSandboxName
   switch r.URL.Path{
   case "/installation/repositories":
    if r.URL.Query().Get("per_page")!="2"{t.Error("scope query mismatch")}
    raw:=jobTestRepo;count:=1
    if write && tc.name=="write scope multiple"{count=2}
    if write && tc.name=="write scope replaced repository"{raw=strings.Replace(raw,"1478892166","1478892167",1)}
    if !write && tc.name=="read scope public"{raw=strings.Replace(raw,`"private":true`,`"private":false`,1)}
    json.NewEncoder(w).Encode(map[string]any{"total_count":count,"repositories":[]json.RawMessage{json.RawMessage(raw)}})
   case prefix:
    raw:=jobTestRepo
    if !write && tc.name=="metadata id changed"{raw=strings.Replace(raw,"1478892166","1478892167",1)}
    w.Write([]byte(raw))
   case prefix+"/git/ref/heads/main":
    heads++
    if tc.name=="redirect denied"{http.Redirect(w,r,"/unexpected",http.StatusFound);return}
    sha,ref,kind:=jobTestSHA,"refs/heads/main","commit"
    if tc.name=="main changed" || tc.name=="main race" && heads==2{sha=strings.Repeat("a",40)}
    if tc.name=="wrong ref"{ref="refs/heads/other"}
    if tc.name=="wrong object type"{kind="tag"}
    json.NewEncoder(w).Encode(map[string]any{"ref":ref,"object":map[string]string{"type":kind,"sha":sha}})
   case prefix+"/actions/workflows/p00-job.yml":
    id,state,path:=7,"active",jobWorkflowPath
    if tc.name=="inactive workflow"{state="disabled_manually"}
    if tc.name=="wrong workflow path"{path="other"}
    if tc.name=="workflow ID changed" && !write{id=8}
    json.NewEncoder(w).Encode(map[string]any{"id":id,"state":state,"path":path})
   case prefix+"/contents/"+jobWorkflowPath:
    if write || r.URL.RawQuery!="ref="+jobTestSHA{t.Error("content read not immutable")}
    if tc.name=="content missing"{w.WriteHeader(404);return}
    data:=base64.StdEncoding.EncodeToString([]byte("test"))
    if tc.name=="content invalid"{data="!"}
    json.NewEncoder(w).Encode(map[string]any{"type":"file","path":jobWorkflowPath,"encoding":"base64","size":4,"content":data})
   default:t.Error("unexpected endpoint");w.WriteHeader(404)
   }
  }));defer s.Close()
  c:=s.Client();c.CheckRedirect=func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}
  read,sha:="read-token",jobTestSHA
  if tc.name=="shared token"{read="write-token"}
  if tc.name=="bad sha"{sha="main"}
  raw,err:=readSandboxDispatchPreflight(context.Background(),c,s.URL,"write-token",read,sha)
  if (err==nil)!=tc.want || calls!=tc.calls || (tc.want && string(raw)!="test") || (!tc.want && raw!=nil){
   t.Fatalf("unexpected preflight: success=%v calls=%d",err==nil,calls)
  }
  if err!=nil && (strings.Contains(err.Error(),"write-token") || strings.Contains(err.Error(),"read-token")){t.Fatal("token leaked")}
 })}
}
