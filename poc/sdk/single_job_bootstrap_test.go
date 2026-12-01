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
 for _,tc:=range []struct{name string;badBase,busy,wrongSet,wrongSession,denied,noReserve bool;wire string;calls int;want bool}{
  {name:"success",calls:4,want:true},
  {name:"actual SDK acquire",wire:"valid",calls:4,want:true},
  {name:"unknown mixed wire",wire:"unknown",calls:4,want:true},
  {name:"missing statistic",wire:"missing",calls:4,want:true},
  {name:"invalid acquisition count",wire:"wrong-count",calls:4,want:true},
  {name:"poll unauthorized",wire:"poll-401",calls:4,want:true},
  {name:"acquisition unauthorized",wire:"acquire-401",calls:4,want:true},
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
    if tc.wire==""{return syntheticResponse(202,map[string]any{}),nil}
    if tc.wire=="poll-401"{return syntheticResponse(401,map[string]any{}),nil}
    raw:=admissionTestWire()
    if tc.wire=="unknown"{raw=admissionTestWire(probeMessage().JobAvailableMessages[0],map[string]string{"messageType":"Unknown"})}
    if tc.wire=="missing"{var v map[string]any;_ = json.Unmarshal(raw,&v);delete(v["statistics"].(map[string]any),"totalBusyRunners");raw,_=json.Marshal(v)}
    return &http.Response{StatusCode:200,Header:make(http.Header),Body:io.NopCloser(strings.NewReader(string(raw)))},nil
   case testAcquire:
    if tc.wire=="acquire-401"{return syntheticResponse(401,map[string]any{}),nil}
    count:=1;if tc.wire=="wrong-count"{count=2}
    return syntheticResponse(200,map[string]any{"count":count,"value":[]int64{42}}),nil
   default:t.Error("unexpected forwarded request");return syntheticResponse(500,map[string]any{}),nil
   }
  })
  session,g,err:=bootstrapSingleJobSession(context.Background(),rt,"installation",probeLabel,7,!tc.noReserve)
  if (err==nil)!=tc.want || calls!=tc.calls{t.Fatalf("unexpected bootstrap: success=%v calls=%d want=%d",err==nil,calls,tc.calls)}
  if tc.want{
   if session==nil || g==nil || !g.matchesSession(session.Session()) || g.acquireURL!=testAcquire{t.Fatal("unbound session")}
   m,err:=session.GetMessage(context.Background(),0,1)
   switch tc.wire{
   case "":
    if err!=nil || m!=nil || calls!=5{t.Fatal("actual SDK poll contract")}
   case "unknown","missing","poll-401":
    if err==nil || m!=nil || calls!=5{t.Fatal("unsafe wire forwarded to SDK")}
    p,_:=newSingleJobProbe(99,probeLabel)
    if g.authorize(p,probeMessage(),true,reviewedSHA,verifiedRun(),reviewedJobWorkflow)==nil{t.Fatal("unsafe wire authorized")}
   default:
    if err!=nil || m==nil || calls!=5{t.Fatal("actual SDK decoded message")}
    p,_:=newSingleJobProbe(99,probeLabel)
    if err:=g.authorize(p,m,true,reviewedSHA,verifiedRun(),reviewedJobWorkflow);err!=nil{t.Fatal("SDK message not bound to wire")}
    err:=p.acquire(context.Background(),session,true,m)
    if tc.wire=="valid"{
     if err!=nil || !g.acquisitionConfirmed(p){t.Fatal("actual SDK acquisition proof")}
    }else if err==nil || g.acquisitionConfirmed(p){t.Fatal("bad count accepted")}
    if _,err:=session.AcquireJobs(context.Background(),[]int64{42});err==nil || calls!=6{t.Fatal("acquire replay forwarded")}
   }
   before:=calls
   if _,err:=session.GetMessage(context.Background(),0,1);err==nil || calls!=before{t.Fatal("poll replay forwarded")}
  }
 })}
}
