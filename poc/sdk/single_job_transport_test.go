package sdk

import(
 "context"
 "encoding/json"
 "io"
 "net/http"
 "strings"
 "testing"

 "github.com/actions/scaleset"
)
const reviewedSHA="0123456789abcdef0123456789abcdef01234567"
const testQueue="https://queue.actions.githubusercontent.com/tenant/messages"
const testBase="https://service.actions.githubusercontent.com/tenant"
const testAcquire=testBase+"/_apis/runtime/runnerscalesets/7/acquirejobs?api-version=6.0-preview"
func verifiedRun()jobRunEvidence{return jobRunEvidence{RunID:99,RepoID:jobProbeRepoID,HeadRepoID:jobProbeRepoID,Attempt:1,Event:"workflow_dispatch",Branch:"main",Path:jobProbePath,HeadSHA:reviewedSHA,Status:"queued",Private:true,NonFork:true,Enabled:true}}
func TestJobRunProvenance(t *testing.T){
 p,_:=newSingleJobProbe(99,probeLabel)
 if !verifyJobRun(p,reviewedSHA,verifiedRun(),reviewedJobWorkflow){t.Fatal("valid provenance rejected")}
 for _,tc:=range []struct{name string;edit func(*jobRunEvidence)}{
  {"wrong repo",func(e *jobRunEvidence){e.RepoID++}},
  {"fork",func(e *jobRunEvidence){e.NonFork=false}},
  {"public",func(e *jobRunEvidence){e.Private=false}},
  {"disabled",func(e *jobRunEvidence){e.Enabled=false}},
  {"wrong head repo",func(e *jobRunEvidence){e.HeadRepoID++}},
  {"rerun",func(e *jobRunEvidence){e.Attempt=2}},
  {"wrong event",func(e *jobRunEvidence){e.Event="push"}},
  {"wrong run",func(e *jobRunEvidence){e.RunID++}},
  {"wrong branch",func(e *jobRunEvidence){e.Branch="other"}},
  {"wrong path",func(e *jobRunEvidence){e.Path="other"}},
  {"wrong commit",func(e *jobRunEvidence){e.HeadSHA=strings.Repeat("a",40)}},
  {"terminal",func(e *jobRunEvidence){e.Status="completed"}},
 }{t.Run(tc.name,func(t *testing.T){e:=verifiedRun();tc.edit(&e);if verifyJobRun(p,reviewedSHA,e,reviewedJobWorkflow){t.Fatal("untrusted run accepted")}})}
 if verifyJobRun(p,reviewedSHA,verifiedRun(),[]byte("changed")){t.Fatal("modified workflow accepted")}
}
type jobRT func(*http.Request)(*http.Response,error)
func(f jobRT)RoundTrip(r *http.Request)(*http.Response,error){return f(r)}
func admissionTestWire(items ...any)[]byte{
 if len(items)==0{items=[]any{probeMessage().JobAvailableMessages[0]}}
 inner,_:=json.Marshal(items)
 raw,_:=json.Marshal(jobEventBatch{MessageID:1,MessageType:"RunnerScaleSetJobMessages",Body:string(inner),Statistics:probeMessage().Statistics})
 return raw
}
func testJobGate(t *testing.T,code int)(*singleJobTransport,*int){
 t.Helper()
 calls:=0
 s:=scaleset.RunnerScaleSetSession{SessionID:[16]byte{1},RunnerScaleSet:&scaleset.RunnerScaleSet{ID:7,Name:probeLabel,RunnerGroupID:1},MessageQueueURL:testQueue,MessageQueueAccessToken:"synthetic"}
 g,err:=newSingleJobTransport(jobRT(func(r *http.Request)(*http.Response,error){calls++;if r.Body!=nil{_ = r.Body.Close()};raw:=admissionTestWire();if r.Method=="POST"{raw=[]byte(`{"count":1,"value":[42]}`)};return &http.Response{StatusCode:code,Body:io.NopCloser(strings.NewReader(string(raw))),Header:make(http.Header)},nil}),s,testBase,probeLabel,7)
 if err!=nil{t.Fatal(err)}
 return g,&calls
}
func jobReq(method,u,body string)*http.Request{
 var r io.Reader;if body!=""{r=strings.NewReader(body)}
 req,err:=http.NewRequestWithContext(context.Background(),method,u,r);if err!=nil{panic(err)}
 req.Header.Set("Authorization","Bearer synthetic")
 if method=="GET"{req.Header.Set(scaleset.HeaderScaleSetMaxCapacity,"1")}else{req.Header.Set("Content-Type","application/json")}
 return req
}
func TestSingleJobTransport(t *testing.T){
 g,calls:=testJobGate(t,200)
 p,_:=newSingleJobProbe(99,probeLabel)
 authorize:=func()error{return g.authorize(p,probeMessage(),true,reviewedSHA,verifiedRun(),reviewedJobWorkflow)}
 if authorize()==nil{t.Fatal("authorization before poll")}
 denied:=func(r *http.Request){t.Helper();if _,err:=g.RoundTrip(r);err==nil{t.Fatal("denied request sent")}}
 denied(jobReq("POST",testAcquire,"[42]"))
 denied(jobReq("GET",testQueue+"?lastMessageId=1",""))
 denied(jobReq("GET",testQueue+"-other",""))
 req:=jobReq("GET",testQueue,"");req.Header.Set(scaleset.HeaderScaleSetMaxCapacity,"2");denied(req)
 req=jobReq("GET",testQueue,"");req.Header.Add("Authorization","Bearer extra");denied(req)
 if _,err:=g.RoundTrip(jobReq("GET",testQueue,""));err!=nil{t.Fatal(err)}
 denied(jobReq("GET",testQueue,""))
 if g.authorize(p,probeMessage(),false,reviewedSHA,verifiedRun(),reviewedJobWorkflow)==nil{t.Fatal("no reservation accepted")}
 altered:=probeMessage();altered.MessageID=2
 if g.authorize(p,altered,true,reviewedSHA,verifiedRun(),reviewedJobWorkflow)==nil{t.Fatal("unobserved message accepted")}
 altered=probeMessage();altered.JobAvailableMessages[0].JobID="different"
 if g.authorize(p,altered,true,reviewedSHA,verifiedRun(),reviewedJobWorkflow)==nil{t.Fatal("unobserved job accepted")}
 otherLabel:="ci-fleet-p00-job-aaaaaaaaaaaaaaaaaaaaaaaa"
 other,_:=newSingleJobProbe(99,otherLabel)
 wrong:=probeMessage();wrong.JobAvailableMessages[0].RequestLabels=[]string{otherLabel}
 if g.authorize(other,wrong,true,reviewedSHA,verifiedRun(),reviewedJobWorkflow)==nil{t.Fatal("cross-set label accepted")}
 p.attempted=true
 if authorize()==nil{t.Fatal("attempted probe authorized")}
 p.attempted=false
 if err:=authorize();err!=nil{t.Fatal(err)}
 if authorize()==nil{t.Fatal("repeat authorization")}
 for _,r:=range []*http.Request{
  jobReq("DELETE",testQueue+"/1",""),
  jobReq("POST",strings.Replace(testAcquire,"/7/","/8/",1),"[42]"),
  jobReq("POST",testAcquire+"&extra=1","[42]"),
  jobReq("POST",testAcquire,"[43]"),
  jobReq("POST",testAcquire,"[42,43]"),
  jobReq("POST",testAcquire,"[42] []"),
 }{denied(r)}
 if _,err:=g.RoundTrip(jobReq("POST",testAcquire,"[42]"));err!=nil{t.Fatal(err)}
 denied(jobReq("POST",testAcquire,"[42]"))
 if *calls!=2{t.Fatal("unexpected forwarded requests")}
}
func TestSingleJobTransportUnauthorized(t *testing.T){
 g,calls:=testJobGate(t,401)
 p,_:=newSingleJobProbe(99,probeLabel)
 if _,err:=g.RoundTrip(jobReq("GET",testQueue,""));err==nil{t.Fatal("401 response exposed to SDK refresh")}
 if g.authorize(p,probeMessage(),true,reviewedSHA,verifiedRun(),reviewedJobWorkflow)==nil{t.Fatal("401 poll authorized acquisition")}
 if _,err:=g.RoundTrip(jobReq("POST",testBase+"/_apis/runtime/runnerscalesets/7/sessions","{}"));err==nil{t.Fatal("refresh allowed")}
 if _,err:=g.RoundTrip(jobReq("GET",testQueue,""));err==nil{t.Fatal("retry allowed")}
 if *calls!=1{t.Fatal("unexpected forwarded requests")}
}
