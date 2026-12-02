//go:build darwin || linux

package sdk

import (
 "context"
 "errors"
 "io"
 "net/http"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/actions/scaleset"
 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

func TestSingleJobTokenBundle(t *testing.T){
 for _,name:=range []string{"success","missing token","duplicate token","expired","near expiry","overlong expiry","issuer refused","no callback","double callback","consumer failed","late issuer error","cancelled"}{t.Run(name,func(t *testing.T){
  ctx,cancel:=context.WithCancel(context.Background());defer cancel()
  if name=="cancelled"{cancel()}
  calls,consumed:=0,0
  issue:=func(_ context.Context,role string,cb func(string,time.Time)error)error{
   calls++
   token:="synthetic-"+role;expiry:=time.Now().Add(time.Hour)
   if role=="job-dispatch"{
    switch name{
    case "missing token":token=""
    case "duplicate token":token="synthetic-write"
    case "expired":expiry=time.Now().Add(-time.Minute)
    case "near expiry":expiry=time.Now().Add(10*time.Second)
    case "overlong expiry":expiry=time.Now().Add(2*time.Hour)
    case "issuer refused":return errors.New(token)
    case "no callback":return nil
    }
   }
   if role=="job-read" && name=="success"{expiry=time.Now().Add(2*time.Minute)}
   err:=cb(token,expiry)
   if role=="job-dispatch" && name=="double callback"{_ = cb(token,expiry)}
   if role=="write" && name=="late issuer error"{return errors.New(token)}
   return err
  }
  err:=withSingleJobTokenBundle(ctx,issue,func(bound context.Context,a,r,d string)error{
   consumed++
   if a!="synthetic-write" || r!="synthetic-job-read" || d!="synthetic-job-dispatch"{t.Error("wrong roles")}
   deadline,ok:=bound.Deadline()
   if !ok || time.Until(deadline)>singleJobAdmissionBudget{t.Error("unbounded lease")}
   if name=="success" && time.Until(deadline)>90*time.Second{t.Error("earliest expiry ignored")}
   if name=="consumer failed"{return errors.New(a)}
   return nil
  })
  want:=name=="success"
  wantConsumed:=0
  if want || name=="consumer failed" || name=="double callback" || name=="late issuer error"{wantConsumed=1}
  wantCalls:=3;if name=="cancelled"{wantCalls=0}
  if (err==nil)!=want || consumed!=wantConsumed || calls!=wantCalls || (err!=nil && strings.Contains(err.Error(),"synthetic-")){t.Fatal("unexpected bundle result")}
 })}
}

func TestSingleJobAdmissionOrchestration(t *testing.T){
 for _,name:=range []string{"success","no approval","missing dispatch permission","create denied","session denied","dispatch denied","acquire denied","JIT denied","late issuer error"}{t.Run(name,func(t *testing.T){
  ctx:=context.Background()
  j,err:=reserveBeforeCreation(journalRoot(t),probeLabel,reviewedSHA);if err!=nil{t.Fatal(err)}
  issued,posts:=0,[]string{}
  issue:=func(_ context.Context,role string,cb func(string,time.Time)error)error{
   issued++
   if role=="job-dispatch" && name=="missing dispatch permission"{return errors.New("denied")}
   err:=cb("synthetic-"+role,time.Now().Add(time.Hour))
   if role=="write" && name=="late issuer error"{return errors.New("synthetic-write")}
   return err
  }
  set:=func()*scaleset.RunnerScaleSet{s:=plannedJobSet(probeLabel);s.ID=7;s.Statistics=&scaleset.RunnerScaleSetStatistic{};return s}
  mutation:=func(phase,kind string)bool{
   posts=append(posts,kind)
   if issued!=3 || !j.record.TokenBundleVerified || j.record.Phase!=phase{t.Error("mutation before verified bundle/intent")}
   return name==kind+" denied"
  }
  rt:=jobRT(func(r *http.Request)(*http.Response,error){
   if r.Body!=nil{_ = r.Body.Close()}
   switch r.URL.String(){
   case sandboxRegistrationURL:
    if r.Header.Get("Authorization")!="Bearer synthetic-write"{t.Error("wrong admin credential")}
    return syntheticResponse(201,map[string]any{"token":"registration","expires_at":time.Now().Add(time.Hour)}),nil
   case adminRegistrationURL:return syntheticResponse(200,map[string]any{"url":testBase,"token":syntheticAdminJWT()}),nil
   case testBase+serviceSetPath+"?api-version=6.0-preview&runnerGroupId=1":
    if j.record.Phase=="create_intent"{return syntheticResponse(200,map[string]any{"count":0,"value":[]int{}}),nil}
    s:=set();if j.record.Phase=="jit_intent"{s.Statistics.TotalAcquiredJobs=1}
    return syntheticResponse(200,map[string]any{"count":1,"value":[]*scaleset.RunnerScaleSet{s}}),nil
   case testBase+serviceSetPath+"?api-version=6.0-preview":
    if mutation("create_intent","create"){return nil,errors.New("unknown")}
    return syntheticResponse(200,set()),nil
   case testBase+serviceSetPath+"/7?api-version=6.0-preview":return syntheticResponse(200,set()),nil
   case testBase+serviceSetPath+"/7/sessions?api-version=6.0-preview":
    if mutation("session_intent","session"){return nil,errors.New("unknown")}
    s:=scaleset.RunnerScaleSetSession{SessionID:[16]byte{1},OwnerName:"ci-fleet-p00-"+strings.TrimPrefix(probeLabel,"ci-fleet-p00-job-"),RunnerScaleSet:&scaleset.RunnerScaleSet{ID:7,Name:probeLabel,RunnerGroupID:1},Statistics:&scaleset.RunnerScaleSetStatistic{},MessageQueueURL:testQueue,MessageQueueAccessToken:"synthetic"}
    return syntheticResponse(200,s),nil
   case jobDispatchURL:
    if r.Header.Get("Authorization")!="Bearer synthetic-job-dispatch"{t.Error("wrong dispatch credential")}
    if mutation("dispatch_intent","dispatch"){return nil,errors.New("unknown")}
    return syntheticResponse(200,map[string]any{"workflow_run_id":99,"run_url":"https://api.github.com/repos/"+jobProbeOwner+"/"+jobProbeRepo+"/actions/runs/99","html_url":sandboxConfigURL+"/actions/runs/99"}),nil
   case testQueue:
    return &http.Response{StatusCode:200,Header:make(http.Header),Body:io.NopCloser(strings.NewReader(string(admissionTestWire())))},nil
   case testAcquire:
    if mutation("acquire_intent","acquire"){return nil,errors.New("unknown")}
    return syntheticResponse(200,map[string]any{"count":1,"value":[]int64{42}}),nil
   case testBase+jobRunnerPath+"?agentName="+probeRunner+"&api-version=6.0-preview":
    return syntheticResponse(200,map[string]any{"count":0,"value":[]int{}}),nil
   case testBase+serviceSetPath+"/7/generatejitconfig?api-version=6.0-preview":
    if mutation("jit_intent","JIT"){return nil,errors.New("unknown")}
    return syntheticResponse(200,scaleset.RunnerScaleSetJitRunnerConfig{Runner:&scaleset.RunnerReference{ID:5,Name:probeRunner,RunnerScaleSetID:7},EncodedJITConfig:"synthetic-jit-secret"}),nil
   case testBase+jobRunnerPath+"/5?api-version=6.0-preview":
    return syntheticResponse(200,&scaleset.RunnerReference{ID:5,Name:probeRunner,RunnerScaleSetID:7}),nil
   default:t.Error("unexpected endpoint");return syntheticResponse(500,nil),nil
   }
  })
  d:=jobAdmissionDependencies{next:rt,scope:func(_ context.Context,token string)error{
   if token!="synthetic-write"{return errors.New("wrong admin")};return nil
  },preflight:func(_ context.Context,w,r,sha string)([]byte,error){
   if w!="synthetic-job-dispatch" || r!="synthetic-job-read" || sha!=reviewedSHA{return nil,errors.New("wrong preflight")};return reviewedJobWorkflow,nil
  },read:func(token string)jobProvenanceReader{
   return func(_ context.Context,id int64,sha string)(poc.JobRunRead,error){
    if token!="synthetic-job-read" || id!=99 || sha!=reviewedSHA{return poc.JobRunRead{},errors.New("wrong read")};return admissionEvidence(),nil
   }
  }}
  result,err:=orchestrateSingleJobAdmission(ctx,j,issue,d,name!="no approval")
  want:=name=="success"
  if (err==nil)!=want || (result!=nil)!=want{t.Fatal("unexpected orchestration result")}
  expected:=map[string]string{"success":"create,session,dispatch,acquire,JIT","no approval":"","missing dispatch permission":"","create denied":"create","session denied":"create,session","dispatch denied":"create,session,dispatch","acquire denied":"create,session,dispatch,acquire","JIT denied":"create,session,dispatch,acquire,JIT","late issuer error":"create,session,dispatch,acquire,JIT"}
  if strings.Join(posts,",")!=expected[name]{t.Fatalf("unexpected mutation sequence %v",posts)}
  if want{
   if j.record.Phase!="jit_verified" || result.credential!=j.credential || result.credential.value!="synthetic-jit-secret"{t.Fatal("missing JIT")}
   result.credential.discard()
  }else if j.credential!=nil{t.Fatal("failed admission retained credential")}
  if name!="no approval"{
   n:=issued
   if _,err:=orchestrateSingleJobAdmission(ctx,j,issue,d,true);err==nil || issued!=n{t.Fatal("orchestration replay")}
  }
  entries,err:=os.ReadDir(j.dir);if err!=nil{t.Fatal(err)}
  for _,e:=range entries{raw,err:=os.ReadFile(filepath.Join(j.dir,e.Name()));if err!=nil || strings.Contains(string(raw),"synthetic-"){t.Fatal("token persisted")}}
 })}
}
