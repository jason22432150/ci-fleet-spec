package sdk

import (
 "bytes"
 _ "embed"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "net/http"
 "net/url"
 "path"
 "regexp"
 "strings"
 "sync"

 "github.com/actions/scaleset"
)

//go:embed p00-job.yml.example
var reviewedJobWorkflow []byte

const jobProbeRepoID int64 = 1478892166
const jobProbePath = ".github/workflows/p00-job.yml"
var jobSHA=regexp.MustCompile(`^[0-9a-f]{40}$`)

// Values must come from authenticated REST run/repository reads and the
// contents API at the exact reviewed commit, NOT the mutable main branch.
type jobRunEvidence struct {
 RunID,RepoID,HeadRepoID int64
 Attempt int
 Event,Branch,Path,HeadSHA,Status string
 Private,NonFork,Enabled bool
}
func verifyJobRun(p *singleJobProbe,sha string,e jobRunEvidence,workflow []byte)bool{
 return p!=nil && !p.quarantined && jobSHA.MatchString(sha) && e.HeadSHA==sha &&
  e.RunID==p.runID && e.RepoID==jobProbeRepoID && e.HeadRepoID==jobProbeRepoID &&
  e.Private && e.NonFork && e.Enabled && e.Attempt==1 && e.Event=="workflow_dispatch" &&
  e.Branch=="main" && e.Path==jobProbePath && (e.Status=="queued" || e.Status=="in_progress") &&
  bytes.Equal(workflow,reviewedJobWorkflow)
}

func jobServiceURL(raw string)(*url.URL,error){
 u,err:=url.Parse(raw)
 if err!=nil || u==nil || u.Scheme!="https" || u.User!=nil || u.Port()!="" ||
  u.Fragment!="" || u.RawPath!="" || u.Opaque!="" || u.ForceQuery ||
  !strings.HasSuffix(strings.ToLower(u.Hostname()),".actions.githubusercontent.com") ||
  !strings.HasPrefix(u.Path,"/") || path.Clean(u.Path)!=u.Path {
  return nil,errors.New("invalid job service URL")
 }
 if _,err:=url.ParseQuery(u.RawQuery);err!=nil{return nil,errors.New("invalid job service query")}
 return u,nil
}

// Narrow transport for an already authenticated session and verified
// service base. This is NOT wired into live P00 yet. No creation, refresh,
// acknowledgement, cleanup, launch or workflow dispatch endpoints.
type singleJobTransport struct{
 mu sync.Mutex
 next http.RoundTripper
 queue,acquireURL,token,label,owner string
 sessionID [16]byte
 setID int
 pollSent,pollOK,acquireSent bool
 requestID int64
}
func newSingleJobTransport(next http.RoundTripper,s scaleset.RunnerScaleSetSession,base,label string,id int)(*singleJobTransport,error){
 if next==nil || id<=0 || !jobProbeLabel.MatchString(label) || s.SessionID==([16]byte{}) ||
  s.RunnerScaleSet==nil || s.RunnerScaleSet.ID!=id || s.RunnerScaleSet.Name!=label ||
  s.RunnerScaleSet.RunnerGroupID!=1 || s.MessageQueueAccessToken=="" {
  return nil,errors.New("invalid single-job session identity")
 }
 q,err:=jobServiceURL(s.MessageQueueURL);if err!=nil{return nil,err}
 b,err:=jobServiceURL(base);if err!=nil || b.RawQuery!=""{return nil,errors.New("invalid job service base")}
 if q.Query().Has("lastMessageId"){return nil,errors.New("unexpected queue cursor")}
 // Match pinned SDK client.requestURL: service base + exact endpoint + version.
 b.Path=strings.TrimRight(b.Path,"/")+fmt.Sprintf("/_apis/runtime/runnerscalesets/%d/acquirejobs",id)
 b.RawQuery="api-version=6.0-preview"
 return &singleJobTransport{next:next,queue:q.String(),acquireURL:b.String(),token:s.MessageQueueAccessToken,label:label,owner:s.OwnerName,sessionID:s.SessionID,setID:id},nil
}

// Called only after the first poll, exact event validation by singleJobProbe,
// immutable workflow proof and reservation verification. No request is sent here.
// The returned adapter remains responsible for calling p.acquire once.
func(t *singleJobTransport)authorize(p *singleJobProbe,m *scaleset.RunnerScaleSetMessage,reserved bool,sha string,e jobRunEvidence,workflow []byte)error{
 t.mu.Lock();defer t.mu.Unlock()
 if !t.pollOK || t.requestID!=0 || t.acquireSent || !reserved || !verifyJobRun(p,sha,e,workflow) || p.label!=t.label || p.attempted ||
  m==nil || m.Statistics==nil || len(m.JobAvailableMessages)!=1 || m.JobAvailableMessages[0]==nil ||
  !p.matches(m.JobAvailableMessages[0].JobMessageBase) ||
  len(m.JobAssignedMessages)!=0 || len(m.JobStartedMessages)!=0 || len(m.JobCompletedMessages)!=0 {
  return errors.New("single-job authorization denied")
 }
 s:=m.Statistics
 if s.TotalAvailableJobs!=1 || s.TotalAcquiredJobs!=0 || s.TotalAssignedJobs!=0 || s.TotalRunningJobs!=0 ||
  s.TotalRegisteredRunners!=0 || s.TotalBusyRunners!=0 || s.TotalIdleRunners!=0 {
  return errors.New("single-job authorization denied")
 }
 t.requestID=m.JobAvailableMessages[0].RunnerRequestID
 return nil
}
func exactHeader(h http.Header,key,value string)bool{
 v:=h.Values(key);return len(v)==1 && v[0]==value
}
func(t *singleJobTransport)RoundTrip(req *http.Request)(*http.Response,error){
 t.mu.Lock()
 allowed,poll:=t.permit(req)
 t.mu.Unlock()
 if !allowed{return nil,errors.New("single-job transport denied request")}
 resp,err:=t.next.RoundTrip(req)
 if poll{
  t.mu.Lock()
  t.pollOK=err==nil && resp!=nil && resp.StatusCode==http.StatusOK
  t.mu.Unlock()
 }
 // No raw error details at the boundary; response remains SDK-owned.
 if err!=nil{return nil,errors.New("single-job transport outcome unknown")}
 return resp,nil
}
func(t *singleJobTransport)permit(req *http.Request)(bool,bool){
 if req==nil || req.URL==nil || req.Host!="" && req.Host!=req.URL.Host ||
  !exactHeader(req.Header,"Authorization","Bearer "+t.token){return false,false}
 u,err:=jobServiceURL(req.URL.String());if err!=nil{return false,false}
 if req.Method==http.MethodGet && u.String()==t.queue && !t.pollSent &&
  exactHeader(req.Header,scaleset.HeaderScaleSetMaxCapacity,"1") &&
  (req.Body==nil || req.Body==http.NoBody){
  t.pollSent=true;return true,true
 }
 if req.Method!=http.MethodPost || u.String()!=t.acquireURL || t.acquireSent ||
  !t.pollOK || t.requestID<=0 || req.Body==nil ||
  !exactHeader(req.Header,"Content-Type","application/json"){return false,false}
 expected,_:=json.Marshal([]int64{t.requestID})
 raw,err:=io.ReadAll(io.LimitReader(req.Body,128))
 _=req.Body.Close()
 if err!=nil || !bytes.Equal(raw,expected){return false,false}
 req.Body=io.NopCloser(bytes.NewReader(raw))
 // Consume before sending, including ambiguous network failure.
 t.acquireSent=true
 return true,false
}

// SDK client calls this adapter with the expected request ID; the HTTP
// transport enforces the same exact JSON body and disables implicit refresh.
var _ http.RoundTripper=(*singleJobTransport)(nil)
var _ acquirer=(*scaleset.MessageSessionClient)(nil)
