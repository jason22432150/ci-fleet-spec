package sdk

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "log/slog"
 "net/http"
 "strings"
 "sync"
 "time"

 "github.com/actions/scaleset"
)

const sandboxConfigURL="https://github.com/"+jobProbeOwner+"/"+jobProbeRepo
const sandboxRegistrationURL="https://api.github.com/repos/"+jobProbeOwner+"/"+jobProbeRepo+"/actions/runners/registration-token"
const adminRegistrationURL="https://api.github.com/actions/runner-registration"
const serviceSetPath="/_apis/runtime/runnerscalesets"

// Bootstrap is an isolated proof of the pinned SDK request sequence.
// It only opens a session on an already verified, exclusive, empty set;
// creation of the set and durable reservation are deliberately separate.
// Do not invoke live until the job supervisor and recovery are integrated.
type jobBootstrapParent struct{
 mu sync.Mutex
 next http.RoundTripper
 installation,registration,admin,base string
 registrationSent,adminSent,listSent,listOK bool
 emptyList bool
 creation *jobCreationGate
 jit *jobJITGate
 strictSessionLabel string
 strictSessionSetID int
}
func safeJobRequest(r *http.Request)bool{
 return r!=nil && r.URL!=nil && r.URL.Scheme=="https" && r.URL.User==nil &&
  r.URL.Port()=="" && r.URL.Fragment=="" && r.URL.RawPath=="" && r.URL.Opaque=="" && !r.URL.ForceQuery &&
  (r.Host=="" || r.Host==r.URL.Host)
}
func exactBody(r *http.Request,expected []byte)bool{
 if r.Body==nil || r.Body==http.NoBody{return len(expected)==0}
 raw,err:=io.ReadAll(io.LimitReader(r.Body,int64(len(expected))+1));_ = r.Body.Close()
 if err!=nil || !bytes.Equal(raw,expected){return false}
 r.Body=io.NopCloser(bytes.NewReader(raw))
 return true
}
func boundedJobResponse(resp *http.Response,limit int64,v any)bool{
 if resp==nil || resp.Body==nil{return false}
 b,err:=io.ReadAll(io.LimitReader(resp.Body,limit+1));_ = resp.Body.Close()
 if err!=nil || int64(len(b))>limit || json.Unmarshal(b,v)!=nil{return false}
 resp.Body=io.NopCloser(bytes.NewReader(b))
 return true
}
func(g *jobBootstrapParent)RoundTrip(r *http.Request)(*http.Response,error){
 g.mu.Lock();defer g.mu.Unlock()
 denied:=errors.New("job bootstrap parent request denied or outcome unknown")
 if !safeJobRequest(r){return nil,denied}
 switch{
 case r.Method=="POST" && r.URL.String()==sandboxRegistrationURL && !g.registrationSent &&
  exactHeader(r.Header,"Authorization","Bearer "+g.installation) && exactBody(r,nil):
  g.registrationSent=true
  resp,err:=g.next.RoundTrip(r)
  var out struct{Token string;Expires time.Time `json:"expires_at"`}
  if err!=nil || resp==nil || resp.StatusCode!=201 || !boundedJobResponse(resp,65536,&out) || out.Token=="" ||
   !out.Expires.After(time.Now()){if resp!=nil && resp.Body!=nil{_ = resp.Body.Close()};return nil,denied}
  g.registration=out.Token
  return resp,nil
 case r.Method=="POST" && r.URL.String()==adminRegistrationURL && g.registration!="" && !g.adminSent &&
  exactHeader(r.Header,"Authorization","RemoteAuth "+g.registration) &&
  exactBody(r,[]byte("{\"url\":\""+sandboxConfigURL+"\",\"runner_event\":\"register\"}\n")):
  g.adminSent=true
  resp,err:=g.next.RoundTrip(r)
  var out struct{URL string;Token string}
  if err!=nil || resp==nil || resp.StatusCode<200 || resp.StatusCode>299 || !boundedJobResponse(resp,65536,&out) || out.Token==""{
   if resp!=nil && resp.Body!=nil{_ = resp.Body.Close()};return nil,denied
  }
  base,err:=jobServiceURL(out.URL)
  if err!=nil || base.RawQuery!=""{_ = resp.Body.Close();return nil,denied}
  g.base=base.String();g.admin=out.Token
  return resp,nil
 case r.Method=="GET" && g.base!="" && !g.listSent &&
  r.URL.String()==g.base+serviceSetPath+"?api-version=6.0-preview&runnerGroupId=1" &&
  exactHeader(r.Header,"Authorization","Bearer "+g.admin) && exactBody(r,nil):
  g.listSent=true
  resp,err:=g.next.RoundTrip(r)
  if err!=nil || resp==nil || resp.StatusCode!=200{if resp!=nil && resp.Body!=nil{_ = resp.Body.Close()};return nil,denied}
  // The SDK decodes the bounded list; count must agree with array length.
  var list struct{Count *int;Value []json.RawMessage}
  want:=1
  if g.emptyList{want=0}
  if !boundedJobResponse(resp,1<<20,&list) || list.Count==nil || *list.Count!=want || len(list.Value)!=want || list.Value==nil{if resp.Body!=nil{_ = resp.Body.Close()};return nil,denied}
  if g.jit!=nil && (want!=1 || !g.jit.acceptSet(list.Value[0])){_ = resp.Body.Close();return nil,denied}
  if g.strictSessionLabel!=""{
   var set scaleset.RunnerScaleSet
   plan:=jobCreationGate{label:g.strictSessionLabel}
   if want!=1 || json.Unmarshal(list.Value[0],&set)!=nil || !plan.matches(&set) ||
    set.ID!=g.strictSessionSetID || !completeAdmissionStatistics(list.Value[0]) ||
    set.Statistics==nil || *set.Statistics!=(scaleset.RunnerScaleSetStatistic{}){
    _ = resp.Body.Close();return nil,denied
   }
  }
  g.listOK=true
  return resp,nil
 default:
  if g.emptyList && g.listOK && g.creation!=nil{return g.creation.roundTrip(r)}
  if !g.emptyList && g.listOK && g.jit!=nil{
   g.jit.base=g.base;g.jit.admin=g.admin
   return g.jit.roundTrip(r)
  }
  return nil,denied
 }
}
type jobBootstrapSession struct{
 mu sync.Mutex
 next http.RoundTripper
 base,admin,owner,label string
 id int
 sent,created bool
 holdPoll bool
 gate *singleJobTransport
}
func(g *jobBootstrapSession)RoundTrip(r *http.Request)(*http.Response,error){
 g.mu.Lock()
 if g.gate!=nil{t:=g.gate;g.mu.Unlock();return t.RoundTrip(r)}
 defer g.mu.Unlock()
 denied:=errors.New("job bootstrap session request denied or outcome unknown")
 expected,_:=json.Marshal(&scaleset.RunnerScaleSetSession{OwnerName:g.owner})
 if !safeJobRequest(r) || g.sent || r.Method!="POST" ||
  r.URL.String()!=fmt.Sprintf("%s%s/%d/sessions?api-version=6.0-preview",g.base,serviceSetPath,g.id) ||
  !exactHeader(r.Header,"Authorization","Bearer "+g.admin) || !exactHeader(r.Header,"Content-Type","application/json") ||
  !exactBody(r,expected){return nil,denied}
 g.sent=true
 r.GetBody=nil
 resp,err:=g.next.RoundTrip(r)
 if err!=nil || resp==nil || resp.StatusCode!=200{if resp!=nil && resp.Body!=nil{_ = resp.Body.Close()};return nil,denied}
 var raw json.RawMessage
 var s scaleset.RunnerScaleSetSession
 if !boundedJobResponse(resp,1<<20,&raw) || json.Unmarshal(raw,&s)!=nil || !g.validSession(s) || (g.holdPoll && !completeAdmissionStatistics(raw)){if resp.Body!=nil{_ = resp.Body.Close()};return nil,denied}
 g.created=true
 return resp,nil
}
func(g *jobBootstrapSession)validSession(s scaleset.RunnerScaleSetSession)bool{
 return s.OwnerName==g.owner && s.SessionID!=([16]byte{}) &&
  s.RunnerScaleSet!=nil && s.RunnerScaleSet.ID==g.id && s.RunnerScaleSet.Name==g.label &&
  s.RunnerScaleSet.RunnerGroupID==1 && s.Statistics!=nil && *s.Statistics==(scaleset.RunnerScaleSetStatistic{}) &&
  s.MessageQueueAccessToken!=""
}
func(g *jobBootstrapSession)bind(s scaleset.RunnerScaleSetSession)(*singleJobTransport,error){
 g.mu.Lock();defer g.mu.Unlock()
 if !g.created || g.gate!=nil || !g.validSession(s){return nil,errors.New("session bootstrap identity not verified")}
 t,err:=newSingleJobTransport(g.next,s,g.base,g.label,g.id);if err!=nil{return nil,err}
 t.holdPoll=g.holdPoll
 g.gate=t
 // Never log either credential or either service URL.
 g.admin=""
 return t,nil
}
func bootstrapJobHTTP(t http.RoundTripper)*http.Client{
 return &http.Client{Transport:t,Timeout:20*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
}
// The caller must already have a freshly verified scoped installation token
// and an exclusive, reserved set. All requests use the official SDK v0.5.0.
// The authenticated service base comes from the SDK registration response,
// never from operator-supplied URL or the queue hostname.
func bootstrapSingleJobSession(ctx context.Context,next http.RoundTripper,token,label string,id int,reserved bool)(*scaleset.MessageSessionClient,*singleJobTransport,error){
 return bootstrapSingleJobSessionWithGate(ctx,next,token,label,id,reserved,false,nil)
}
func bootstrapSingleJobSessionWithGate(ctx context.Context,next http.RoundTripper,token,label string,id int,reserved,holdPoll bool,beforeSession func()error)(*scaleset.MessageSessionClient,*singleJobTransport,error){
 fail:=errors.New("single-job bootstrap failed; retain resources and do not retry")
 if !reserved || next==nil || token=="" || id<=0 || !jobProbeLabel.MatchString(label){return nil,nil,fail}
 parent:=&jobBootstrapParent{next:next,installation:token}
 if holdPoll{parent.strictSessionLabel=label;parent.strictSessionSetID=id}
 c,err:=scaleset.NewClientWithPersonalAccessToken(scaleset.NewClientWithPersonalAccessTokenConfig{GitHubConfigURL:sandboxConfigURL,PersonalAccessToken:token},scaleset.WithHTTPClient(bootstrapJobHTTP(parent)),scaleset.WithRetry(scaleset.RetryConfig{}),scaleset.WithLogger(slog.New(slog.DiscardHandler)))
 if err!=nil{return nil,nil,fail}
 sets,err:=c.ListRunnerScaleSets(ctx,1)
 if err!=nil || !parent.listOK || len(sets)!=1{return nil,nil,fail}
 s:=sets[0]
 if s.ID!=id || s.Name!=label || s.RunnerGroupID!=1 || !s.RunnerSetting.DisableUpdate ||
  s.Statistics==nil || *s.Statistics!=(scaleset.RunnerScaleSetStatistic{}){return nil,nil,fail}
 if ctx.Err()!=nil || (holdPoll && (beforeSession==nil || beforeSession()!=nil)){return nil,nil,fail}
 owner:="ci-fleet-p00-"+strings.TrimPrefix(label,"ci-fleet-p00-job-")
 sessionGate:=&jobBootstrapSession{next:next,base:parent.base,admin:parent.admin,owner:owner,label:label,id:id,holdPoll:holdPoll}
 session,err:=c.MessageSessionClient(ctx,id,owner,scaleset.WithHTTPClient(bootstrapJobHTTP(sessionGate)),scaleset.WithRetry(scaleset.RetryConfig{}),scaleset.WithLogger(slog.New(slog.DiscardHandler)))
 if err!=nil || session==nil{return nil,nil,fail}
 gate,err:=sessionGate.bind(session.Session())
 if err!=nil{return nil,nil,fail}
 return session,gate,nil
}
