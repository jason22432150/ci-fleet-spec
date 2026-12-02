package poc

import (
 "context"
 "encoding/json"
 "errors"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
 "time"
)

func TestJobDispatchTokenScope(t *testing.T){
 for _,tc:=range []struct{name string;posts int;want bool}{
  {"least privilege",1,true},
  {"installed read",0,false},
  {"installed missing",0,false},
  {"all repositories",0,false},
  {"suspended installation",0,false},
  {"returned read",1,false},
  {"extra administration",1,false},
  {"extra contents",1,false},
  {"missing metadata",1,false},
  {"metadata write",1,false},
  {"expired token",1,false},
  {"overlong expiry",1,false},
  {"wrong repository",1,false},
  {"multiple repositories",1,false},
  {"consumer error",1,false},
  {"exchange denied",1,false},
 }{t.Run(tc.name,func(t *testing.T){
  now:=time.Now()
  posts,consumed:=0,0
  server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   switch r.URL.Path{
   case "/repos/"+AppSandboxName+"/installation":
    if r.Method!="GET" || r.Header.Get("Authorization")!="Bearer synthetic-jwt"{t.Error("invalid lookup")}
    selection,installed:="selected","write"
    if tc.name=="all repositories"{selection="all"}
    if tc.name=="installed read"{installed="read"}
    if tc.name=="installed missing"{installed=""}
    v:=map[string]any{"id":9,"repository_selection":selection,"account":map[string]string{"login":"jason22432150"},"permissions":map[string]string{"actions":installed,"administration":"write","contents":"read"}}
    if tc.name=="suspended installation"{v["suspended_at"]=now}
    json.NewEncoder(w).Encode(v)
   case "/app/installations/9/access_tokens":
    posts++
    var q struct{IDs []int64 `json:"repository_ids"`;Permissions map[string]string}
    if r.Method!="POST" || r.Header.Get("Authorization")!="Bearer synthetic-jwt" ||
     json.NewDecoder(r.Body).Decode(&q)!=nil || len(q.IDs)!=1 || q.IDs[0]!=appSandboxID ||
     len(q.Permissions)!=1 || q.Permissions["actions"]!="write"{t.Error("unsafe permission request")}
    if tc.name=="exchange denied"{w.WriteHeader(403);w.Write([]byte("sensitive-body"));return}
    perms:=map[string]string{"actions":"write","metadata":"read"}
    switch tc.name{
    case "returned read":perms["actions"]="read"
    case "extra administration":perms["administration"]="write"
    case "extra contents":perms["contents"]="read"
    case "missing metadata":delete(perms,"metadata")
    case "metadata write":perms["metadata"]="write"
    }
    expires:=now.Add(time.Hour)
    if tc.name=="expired token"{expires=now.Add(-time.Second)}
    if tc.name=="overlong expiry"{expires=now.Add(2*time.Hour)}
    w.WriteHeader(201)
    json.NewEncoder(w).Encode(map[string]any{"token":"synthetic-dispatch-secret","expires_at":expires,"permissions":perms})
   case "/installation/repositories":
    if r.Method!="GET" || r.Header.Get("Authorization")!="Bearer synthetic-dispatch-secret"{t.Error("invalid scope lookup")}
    count,repo:=1,jobTestRepo
    if tc.name=="multiple repositories"{count=2}
    if tc.name=="wrong repository"{repo=strings.Replace(repo,"1478892166","1478892167",1)}
    json.NewEncoder(w).Encode(map[string]any{"total_count":count,"repositories":[]json.RawMessage{json.RawMessage(repo)}})
   case "/repos/"+AppSandboxName:
    if r.Method!="GET" || r.Header.Get("Authorization")!="Bearer synthetic-dispatch-secret"{t.Error("invalid metadata lookup")}
    w.Write([]byte(jobTestRepo))
   default:t.Error("unexpected endpoint");w.WriteHeader(404)
   }
  }))
  defer server.Close()
  _,err:=checkAppScopeWithPermission(context.Background(),server.Client(),server.URL,"synthetic-jwt",now,"job-dispatch",func(token string)error{
   consumed++
   if token!="synthetic-dispatch-secret"{t.Error("wrong token")}
   if tc.name=="consumer error"{return errors.New(token)}
   return nil
  })
  wantCalls:=0;if tc.want || tc.name=="consumer error"{wantCalls=1}
  if (err==nil)!=tc.want || consumed!=wantCalls || posts!=tc.posts{t.Fatalf("unexpected exchange: success=%v posts=%d consumed=%d",err==nil,posts,consumed)}
  if err!=nil && (strings.Contains(err.Error(),"synthetic-dispatch-secret") || strings.Contains(err.Error(),"sensitive-body")){t.Fatal("secret leaked")}
 })}
}

func TestJobDispatchTokenApproval(t *testing.T){
 ctx:=context.Background()
 if _,err:=WithSandboxJobDispatchToken(ctx,"12345","not-a-key",false,func(string)error{return nil});err==nil || err.Error()!="explicit job-dispatch token exchange approval required"{t.Fatal("missing approval")}
 if _,err:=WithSandboxJobDispatchToken(ctx,"12345","not-a-key",true,nil);err==nil || err.Error()!="explicit job-dispatch token exchange approval required"{t.Fatal("missing consumer")}
 if _,err:=checkAppScopeWithPermission(ctx,nil,"","",time.Now(),"job-dispatch",nil);err==nil{t.Fatal("internal exchange without consumer accepted")}
}
