package sdk

import(
 "context"
 "encoding/base64"
 "encoding/json"
 "fmt"
 "io"
 "net/http"
 "strings"
 "testing"
 "time"

 "github.com/actions/scaleset"
)
func syntheticAdminJWT()string{
 enc:=base64.RawURLEncoding.EncodeToString
 return enc([]byte(`{"alg":"HS256","typ":"JWT"}`))+"."+enc([]byte(fmt.Sprintf(`{"exp":%d}`,time.Now().Add(time.Hour).Unix())))+"."+enc([]byte("fake-signature"))
}
func syntheticResponse(status int,v any)*http.Response{
 raw,_:=json.Marshal(v)
 return &http.Response{StatusCode:status,Header:make(http.Header),Body:io.NopCloser(strings.NewReader(string(raw)))}
}
func TestSingleJobSDKBootstrap(t *testing.T){
 for _,tc:=range []struct{name string;badBase,busy,wrongSet,wrongSession,denied,noReserve bool;calls int;want bool}{
  {name:"success",calls:4,want:true},
  {name:"untrusted base",badBase:true,calls:2},
  {name:"busy set",busy:true,calls:3},
  {name:"wrong set",wrongSet:true,calls:3},
  {name:"wrong session",wrongSession:true,calls:4},
  {name:"session denied",denied:true,calls:4},
  {name:"no reservation",noReserve:true},
 }{t.Run(tc.name,func(t *testing.T){
  calls:=0;admin:=syntheticAdminJWT()
  rt:=jobRT(func(r *http.Request)(*http.Response,error){
   calls++
   if r.Body!=nil{_ = r.Body.Close()}
   switch r.URL.String(){
   case sandboxRegistrationURL:
    return syntheticResponse(201,map[string]any{"token":"registration","expires_at":time.Now().Add(time.Hour)}),nil
   case adminRegistrationURL:
    base:=testBase;if tc.badBase{base="https://evil.invalid/tenant"}
    return syntheticResponse(200,map[string]any{"url":base,"token":admin}),nil
   case testBase+serviceSetPath+"?api-version=6.0-preview&runnerGroupId=1":
    s:=scaleset.RunnerScaleSet{ID:7,Name:probeLabel,RunnerGroupID:1,RunnerSetting:scaleset.RunnerSetting{DisableUpdate:true},Statistics:&scaleset.RunnerScaleSetStatistic{}}
    if tc.busy{s.Statistics.TotalBusyRunners=1}
    if tc.wrongSet{s.ID=8}
    return syntheticResponse(200,map[string]any{"count":1,"value":[]scaleset.RunnerScaleSet{s}}),nil
   case testBase+serviceSetPath+"/7/sessions?api-version=6.0-preview":
    if tc.denied{return syntheticResponse(401,map[string]any{}),nil}
    owner:="ci-fleet-p00-"+strings.TrimPrefix(probeLabel,"ci-fleet-p00-job-")
    if tc.wrongSession{owner="other"}
    return syntheticResponse(200,scaleset.RunnerScaleSetSession{SessionID:[16]byte{1},OwnerName:owner,RunnerScaleSet:&scaleset.RunnerScaleSet{ID:7,Name:probeLabel,RunnerGroupID:1},Statistics:&scaleset.RunnerScaleSetStatistic{},MessageQueueURL:testQueue,MessageQueueAccessToken:"synthetic"}),nil
   case testQueue:
    return syntheticResponse(202,map[string]any{}),nil
   default:t.Error("unexpected forwarded request");return syntheticResponse(500,map[string]any{}),nil
   }
  })
  session,g,err:=bootstrapSingleJobSession(context.Background(),rt,"installation",probeLabel,7,!tc.noReserve)
  if (err==nil)!=tc.want || calls!=tc.calls{t.Fatalf("unexpected bootstrap: success=%v calls=%d want=%d",err==nil,calls,tc.calls)}
  if tc.want{
   if session==nil || g==nil || !g.matchesSession(session.Session()) || g.acquireURL!=testAcquire{t.Fatal("unbound session")}
   m,err:=session.GetMessage(context.Background(),0,1)
   if err!=nil || m!=nil || calls!=5{t.Fatal("actual SDK poll contract")}
   if _,err:=session.GetMessage(context.Background(),0,1);err==nil || calls!=5{t.Fatal("poll replay forwarded")}
  }
 })}
}
