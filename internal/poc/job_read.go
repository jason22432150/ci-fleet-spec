package poc

import (
 "context"
 "encoding/base64"
 "encoding/json"
 "errors"
 "net/http"
 "net/url"
 "regexp"
 "strings"
 "strconv"
 "time"
)

var immutableSHA=regexp.MustCompile(`^[0-9a-f]{40}$`)
const jobWorkflowPath=".github/workflows/p00-job.yml"

// JobReadEvidence is sanitized; no file bytes, job names, credentials or IDs.
type JobReadEvidence struct {
 Scope SandboxEvidence `json:"scope"`
 RunsRead bool `json:"runs_read"`
 WorkflowsRead bool `json:"workflows_read"`
 ContentsRead bool `json:"contents_read"`
 NoRuns bool `json:"no_runs"`
 NoWorkflows bool `json:"no_workflows"`
}
func jobReadClient()*http.Client{return &http.Client{Timeout:15*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}}

// Probe uses only GETs after the separate read-only token exchange.
// README is an existing, non-secret file at the operator-specified commit.
// No workflow content is activated or mutated.
func CheckSandboxJobRead(ctx context.Context,token,sha string)(JobReadEvidence,error){
 return checkSandboxJobRead(ctx,jobReadClient(),"https://api.github.com",token,sha)
}
func checkSandboxJobRead(ctx context.Context,c *http.Client,base,token,sha string)(JobReadEvidence,error){
 var e JobReadEvidence
 if !immutableSHA.MatchString(sha){return e,errors.New("reviewed immutable commit SHA required")}
 scope,err:=checkSandbox(ctx,c,base,AppSandboxName,token);if err!=nil{return e,err};e.Scope=scope
 prefix:="/repos/"+AppSandboxName
 for _,x:=range []struct{endpoint,key string;read,empty *bool}{
  {"/actions/runs?per_page=1","workflow_runs",&e.RunsRead,&e.NoRuns},
  {"/actions/workflows?per_page=1","workflows",&e.WorkflowsRead,&e.NoWorkflows},
 }{
  var raw map[string]json.RawMessage
  if err:=sandboxGET(ctx,c,base,token,prefix+x.endpoint,&raw);err!=nil{return e,errors.New("sandbox Actions read failed: "+x.key)}
  var n *int
  var items []json.RawMessage
  if json.Unmarshal(raw["total_count"],&n)!=nil || n==nil || *n<0 ||
   json.Unmarshal(raw[x.key],&items)!=nil || items==nil || len(items)>1 || (*n==0)!=(len(items)==0){
   return e,errors.New("invalid Actions list evidence")
  }
  *x.read=true;*x.empty=*n==0
 }
 if _,err:=readJobContent(ctx,c,base,token,"README.md",sha);err!=nil{return e,errors.New("sandbox Contents read failed")}
 e.ContentsRead=true
 return e,nil
}
func readJobContent(ctx context.Context,c *http.Client,base,token,file,sha string)([]byte,error){
 if (file!="README.md" && file!=jobWorkflowPath) || !immutableSHA.MatchString(sha){return nil,errors.New("content identity denied")}
 var f struct{Type,Path,Encoding,Content string;Size *int}
 if err:=sandboxGET(ctx,c,base,token,"/repos/"+AppSandboxName+"/contents/"+file+"?ref="+url.QueryEscape(sha),&f);err!=nil{return nil,errors.New("immutable content read failed")}
 if f.Type!="file" || f.Path!=file || f.Encoding!="base64" || f.Size==nil || *f.Size<1 || *f.Size>65536{return nil,errors.New("invalid content metadata")}
 raw,err:=base64.StdEncoding.DecodeString(f.Content)
 if err!=nil || len(raw)!=*f.Size{return nil,errors.New("invalid content encoding")}
 return raw,nil
}

// JobRunRead is internal evidence for the later acquisition gate, not
// a user-facing assertion or an authorization to acquire. Contents are
// fetched at the exact reviewed SHA; never follow download URLs.
type JobRunRead struct{
 RunID,RepoID,HeadRepoID int64
 Attempt int
 Event,Branch,Path,HeadSHA,Status,Conclusion string
 Private,NonFork,Enabled bool
 Workflow []byte
}
func ReadSandboxJobRun(ctx context.Context,token string,runID int64,sha string)(JobRunRead,error){
 return readSandboxJobRun(ctx,jobReadClient(),"https://api.github.com",token,runID,sha)
}
func readSandboxJobRun(ctx context.Context,c *http.Client,base,token string,runID int64,sha string)(JobRunRead,error){
 return readSandboxJobRunState(ctx,c,base,token,runID,sha,false)
}
func readSandboxJobRunState(ctx context.Context,c *http.Client,base,token string,runID int64,sha string,terminal bool)(JobRunRead,error){
 var e JobRunRead
 if runID<=0 || !immutableSHA.MatchString(sha){return e,errors.New("invalid run identity")}
 if _,err:=checkSandbox(ctx,c,base,AppSandboxName,token);err!=nil{return e,err}
 var run struct{
  ID int64 `json:"id"`
  Attempt int `json:"run_attempt"`
  Event string `json:"event"`
  Branch string `json:"head_branch"`
  SHA string `json:"head_sha"`
  Path string `json:"path"`
  Status string `json:"status"`
  Conclusion string `json:"conclusion"`
  Repo repository `json:"repository"`
  HeadRepo repository `json:"head_repository"`
 }
 if err:=sandboxGET(ctx,c,base,token,"/repos/"+AppSandboxName+"/actions/runs/"+strconv.FormatInt(runID,10),&run);err!=nil{return e,errors.New("sandbox run read failed")}
 if run.ID!=runID || run.Attempt!=1 || run.Event!="workflow_dispatch" || run.Branch!="main" || run.SHA!=sha ||
  run.Path!=jobWorkflowPath || (!terminal && run.Status!="queued" && run.Status!="in_progress") || (terminal && (run.Status!="completed" || !knownJobConclusion(run.Conclusion))) ||
  run.Repo.ID!=appSandboxID || run.HeadRepo.ID!=appSandboxID ||
  !strings.EqualFold(run.Repo.FullName,AppSandboxName) || !strings.EqualFold(run.HeadRepo.FullName,AppSandboxName) ||
  !run.Repo.Private || run.Repo.Fork || !run.HeadRepo.Private || run.HeadRepo.Fork{return e,errors.New("run provenance mismatch")}
 raw,err:=readJobContent(ctx,c,base,token,jobWorkflowPath,sha);if err!=nil{return e,err}
 // Scope was checked separately; don't rely on partial embedded repository flags.
 return JobRunRead{RunID:run.ID,RepoID:run.Repo.ID,HeadRepoID:run.HeadRepo.ID,Attempt:run.Attempt,Event:run.Event,Branch:run.Branch,Path:run.Path,HeadSHA:run.SHA,Status:run.Status,Conclusion:run.Conclusion,Private:true,NonFork:true,Enabled:true,Workflow:raw},nil
}
