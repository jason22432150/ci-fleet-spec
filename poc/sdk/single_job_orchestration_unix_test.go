//go:build darwin || linux

package sdk

import (
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "net/http"
 "os"
 "os/exec"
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
 for _,name:=range []string{"success","no approval","missing dispatch permission","create denied","session denied","dispatch denied","acquire denied","JIT denied","late issuer error","vertical success","vertical early ACK","vertical ambiguous ACK","vertical receipt failure","vertical intent failure","vertical wrong handle","vertical unknown event","vertical terminal failed job","vertical terminal read error","vertical terminal wrong runner","vertical terminal stale","vertical terminal write failure","vertical concurrent success","vertical concurrent invalid start","vertical concurrent ambiguous ACK","vertical concurrent unknown event","vertical concurrent missing exit","vertical concurrent receipt failure","stage changed before tokens","stage changed during tokens","stage changed after JIT","copied permit","expired approval","lifecycle success","lifecycle denied","lifecycle wrong binding","lifecycle wrong pin","lifecycle expired","lifecycle command denied","lifecycle terminal denied"}{t.Run(name,func(t *testing.T){
  ctx:=context.Background()
  vertical:=strings.HasPrefix(name,"vertical ")
  if os.Geteuid()==0{t.Skip("nonroot stage fixture required")}
  j,err:=reserveBeforeCreation(journalRoot(t),probeLabel,reviewedSHA);if err!=nil{t.Fatal(err)}
  permit:=admissionFixturePermit(t,j)
  if name=="no approval"{permit=nil}
  if name=="copied permit"{copy:=*permit;permit=&copy}
  if name=="expired approval"{permit.approval.ExpiresUnix=time.Now().Unix()-1}
  changeStage:=func(){if os.WriteFile(filepath.Join(j.admissionPermit.stage.path,"job-runner","bin","Runner.Listener"),[]byte("changed"),0700)!=nil{t.Fatal("fixture change")}}
  if name=="stage changed before tokens"{changeStage()}
  issued,posts:=0,[]string{}
  issue:=func(_ context.Context,role string,cb func(string,time.Time)error)error{
   issued++
   if role=="job-dispatch" && name=="stage changed during tokens"{changeStage()}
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
    if name=="stage changed after JIT"{changeStage()}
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
  if strings.HasPrefix(name,"lifecycle "){
   verifyLifecycleFixture(t,j,permit,issue,d,name,&issued,&posts)
   return
  }
  result,err:=orchestrateSingleJobAdmission(ctx,j,issue,d,permit)
  want:=name=="success" || vertical
  if (err==nil)!=want || (result!=nil)!=want{t.Fatal("unexpected orchestration result")}
  expected:=map[string]string{"success":"create,session,dispatch,acquire,JIT","no approval":"","missing dispatch permission":"","create denied":"create","session denied":"create,session","dispatch denied":"create,session,dispatch","acquire denied":"create,session,dispatch,acquire","JIT denied":"create,session,dispatch,acquire,JIT","late issuer error":"create,session,dispatch,acquire,JIT"}
  expectedPosts:=expected[name];if vertical || name=="stage changed after JIT"{expectedPosts=expected["success"]}
  if (name=="no approval" || name=="copied permit" || name=="expired approval" || name=="stage changed before tokens") && issued!=0{t.Fatal("token issued without valid plan")}
  if name=="stage changed during tokens" && issued!=3{t.Fatal("bundle fixture not reached")}
  if strings.Join(posts,",")!=expectedPosts{t.Fatalf("unexpected mutation sequence %v",posts)}
  if want{
   if j.record.Phase!="jit_verified" || result.credential!=j.credential || result.credential.value!="synthetic-jit-secret"{t.Fatal("missing JIT")}
   if vertical{verifySyntheticVerticalEvents(t,j,result,name)}else{result.credential.discard()}
  }else if j.credential!=nil{t.Fatal("failed admission retained credential")}
  if j.record.TokenExchangeAttempted{
   n:=issued
   if _,err:=orchestrateSingleJobAdmission(ctx,j,issue,d,permit);err==nil || issued!=n{t.Fatal("orchestration replay")}
  }
  entries,err:=os.ReadDir(j.dir);if err!=nil{t.Fatal(err)}
  for _,e:=range entries{raw,err:=os.ReadFile(filepath.Join(j.dir,e.Name()));if err!=nil || strings.Contains(string(raw),"synthetic-"){t.Fatal("token persisted")}}
 })}
}

func verifySyntheticVerticalEvents(t *testing.T,j *jobJournal,a *admittedNativeJob,name string){
 t.Helper()
 ctx:=context.Background();p,g,c:=a.probe,a.gate,a.credential
 if j.nativeStage==nil || j.record.NativeBinding==nil{t.Fatal("admission stage not bound")}
 dir:=j.nativeStage.path
 raw,_:=json.Marshal(j.record.NativeBinding)
 cmd:=exec.Command(os.Args[0],"-test.run=^TestNativeReportFixtureSupervisor$")
 cmd.Env=[]string{"P00_REPORT_FIXTURE=vertical","P00_REPORT_BINDING="+string(raw)}
 concurrent:=strings.HasPrefix(name,"vertical concurrent ")
 release:=filepath.Join(dir,"fixture-release")
 if concurrent{cmd.Env=[]string{"P00_REPORT_FIXTURE="+strings.TrimPrefix(name,"vertical "),"P00_REPORT_BINDING="+string(raw),"P00_REPORT_RELEASE="+release}}
 h,err:=launchOwnedNativeSupervisor(ctx,j,p,g,reviewedSHA,c,cmd,true)
 if err!=nil || h==nil{t.Fatal("launch")}
 if concurrent{verifyConcurrentFixture(t,j,p,g,h,release,name);return}
 // No network transport, no attachment to g.eventPhase, no live ACK.
 st,err:=newJobEventState(p);if err!=nil{t.Fatal("event state")}
 calls:=0
 e,err:=newJobEventTransport(jobRT(func(r *http.Request)(*http.Response,error){
  calls++
  if r.Method=="DELETE"{
   if j.record.NativeEventAckPending!=st.pending || j.record.Phase!="native_report_observed"{t.Error("ACK before durable intent")}
   if name=="vertical ambiguous ACK"{return nil,errors.New("unknown")}
   return syntheticResponse(204,nil),nil
  }
  wire:=eventWire(st.cursor+1,assignedEvent(),startedEvent(),completedEvent())
  if name=="vertical unknown event"{wire=eventWire(st.cursor+1,map[string]string{"messageType":"Unknown"})}
  var v any;_ = json.Unmarshal(wire,&v)
  return syntheticResponse(200,v),nil
 }),g,st);if err!=nil{t.Fatal("event transport")}
 ack:=&fakeEventAcker{g:e,s:j.session.Session()}
 if name=="vertical early ACK"{
  // Check the saver directly under its documented event lock so a
  // denial does not quarantine the fixture before natural report Wait.
  e.mu.Lock();err=j.nativeEventSaver(e,h,reviewedSHA)(ctx,st.checkpoint());e.mu.Unlock()
  if err==nil || calls!=0 || j.record.NativeEventAckPending!=0{t.Fatal("premature intent")}
 }
 if collectNativeJobReport(ctx,j,h)!=nil{t.Fatal("report")}
 if name=="vertical early ACK"{return}
 if name=="vertical wrong handle"{
  copy:=*h
  if e.ack(ctx,ack,j.nativeEventSaver(e,&copy,reviewedSHA))==nil || calls!=0{t.Fatal("copied handle allowed ACK")}
  return
 }
 if name=="vertical intent failure"{
  path:=filepath.Join(j.dir,fmt.Sprintf("%06d.json",j.record.Sequence+1))
  if os.WriteFile(path,[]byte("{}"),0600)!=nil{t.Fatal("fixture")}
 }
 if err=e.ack(ctx,ack,j.nativeEventSaver(e,h,reviewedSHA));name=="vertical intent failure"{
  if err==nil || calls!=0 || !p.quarantined{t.Fatal("ACK after failed intent")};return
 }
 if name=="vertical ambiguous ACK"{
  if err==nil || calls!=1 || j.record.NativeEventAckPending!=p.admissionMessageID ||
   j.record.NativeEventAckCursor!=0 || !p.quarantined{t.Fatal("ambiguous ACK not retained")}
  if e.ack(ctx,ack,j.nativeEventSaver(e,h,reviewedSHA))==nil || calls!=1{t.Fatal("ACK replay")}
  return
 }
 if err!=nil || calls!=1{t.Fatal("initial ACK")}
 if name=="vertical receipt failure"{
  path:=filepath.Join(j.dir,fmt.Sprintf("%06d.json",j.record.Sequence+1))
  if os.WriteFile(path,[]byte("{}"),0600)!=nil{t.Fatal("fixture")}
  if j.confirmNativeEventAck(ctx,e,h,reviewedSHA)==nil || !p.quarantined ||
   j.record.NativeEventAckPending!=p.admissionMessageID || j.record.NativeEventAckCursor!=0{t.Fatal("receipt failure not fenced")}
  return
 }
 if j.confirmNativeEventAck(ctx,e,h,reviewedSHA)!=nil ||
  j.record.NativeEventAckCursor!=p.admissionMessageID || j.record.NativeEventAckPending!=0{t.Fatal("receipt")}
 if j.confirmNativeEventAck(ctx,e,h,reviewedSHA)==nil{t.Fatal("receipt replay")}
 url:=fmt.Sprintf("%s?lastMessageId=%d",testQueue,st.cursor)
 _,err=e.RoundTrip(jobReq("GET",url,""))
 if name=="vertical unknown event"{
  if err==nil || !p.quarantined || calls!=2{t.Fatal("unknown event accepted")}
  return
 }
 if err!=nil || e.processPolled()!=nil || e.ack(ctx,ack,j.nativeEventSaver(e,h,reviewedSHA))!=nil ||
  j.confirmNativeEventAck(ctx,e,h,reviewedSHA)!=nil{t.Fatal("terminal event")}
 if calls!=3 || !j.record.Completed || j.record.NativeEventAckPending!=0 ||
  j.record.NativeEventAckCursor!=p.admissionMessageID+1 || j.record.MessageID!=p.admissionMessageID ||
  j.record.Phase!="native_report_observed" || !j.record.NativeReportObserved{t.Fatal("wrong final evidence")}
 verifySyntheticNativeTerminal(t,j,e,h,name)
 // Real journal saver remains closed, and no resource cleanup is done.
 if j.checkpoint(ctx,p,g,reviewedSHA,jobEventCheckpoint{RunID:p.runID,RequestID:p.requestID,MessageID:st.cursor,Assigned:true,Started:true,Completed:true})==nil{t.Fatal("live ACK enabled")}
}

func verifySyntheticNativeTerminal(t *testing.T,j *jobJournal,e *jobEventTransport,h *ownedNativeSupervisor,name string){
 t.Helper()
 ctx:=context.Background()
 p:=e.state.p
 now:=time.Now()
 run:=admissionEvidence();run.Status="completed";run.Conclusion="success"
 if name=="vertical terminal failed job"{run.Conclusion="failure"}
 terminal:=poc.JobTerminalRead{Run:run,RESTJobID:123,RunnerID:p.runnerID,RunnerName:p.runnerName,Label:p.label,Conclusion:run.Conclusion,ObservedAt:now}
 switch name{
 case "vertical terminal wrong runner":terminal.RunnerID++
 case "vertical terminal stale":terminal.ObservedAt=now.Add(-31*time.Second)
 }
 busy:=false
 observation:=poc.CleanupObservation{RepoID:jobProbeRepoID,RunnerID:int64(p.runnerID),ScaleSetID:j.record.SetID,RunnerName:p.runnerName,OwnerID:j.sessionGate.owner,Status:"offline",Busy:&busy,ObservedAt:now}
 if j.reviewNativeCleanup(ctx,e,h,reviewedSHA,observation,now)!=poc.Quarantine{t.Fatal("cleanup review before terminal receipt")}
 reads:=0
 read:=func(_ context.Context,probe *singleJobProbe,sha string)(poc.JobTerminalRead,error){
  reads++
  if probe!=p || sha!=reviewedSHA{t.Error("terminal read identity")}
  if name=="vertical terminal read error"{return poc.JobTerminalRead{},errors.New("synthetic read error")}
  return terminal,nil
 }
 copyHandle:=*h
 if j.recordNativeTerminal(ctx,e,&copyHandle,reviewedSHA,read)==nil || reads!=0{t.Fatal("copied terminal handle")}
 if name=="vertical terminal write failure"{
  if os.WriteFile(filepath.Join(j.dir,fmt.Sprintf("%06d.json",j.record.Sequence+1)),[]byte("{}"),0600)!=nil{t.Fatal("fixture")}
 }
 err:=j.recordNativeTerminal(ctx,e,h,reviewedSHA,read)
 want:=name=="vertical success" || name=="vertical terminal failed job"
 if (err==nil)!=want || reads!=1{t.Fatal("terminal receipt decision")}
 if !want{
  if j.record.NativeRESTJobID!=0 || j.reviewNativeCleanup(ctx,e,h,reviewedSHA,observation,time.Now())!=poc.Quarantine{t.Fatal("failed terminal read qualified")}
  return
 }
 if j.record.NativeRESTJobID!=123 || j.record.NativeRESTJobID==j.record.RequestID ||
  j.record.NativeRESTConclusion!=run.Conclusion || j.record.NativeRESTObservedUnixNano!=now.UnixNano() ||
  j.record.Phase!="native_report_observed" || !j.record.NativeReportObserved{t.Fatal("terminal receipt mismatch")}
 if j.recordNativeTerminal(ctx,e,h,reviewedSHA,read)==nil || reads!=1{t.Fatal("terminal receipt replay")}
 for _,tc:=range []struct{name string;edit func(*poc.CleanupObservation);advance time.Duration;want poc.CleanupDecision}{
  {name:"offline exact identity without containment",want:poc.Quarantine},
  {name:"online",edit:func(o *poc.CleanupObservation){o.Status="online"},want:poc.Retain},
  {name:"busy",edit:func(o *poc.CleanupObservation){v:=true;o.Busy=&v},want:poc.Retain},
  {name:"unknown busy",edit:func(o *poc.CleanupObservation){o.Busy=nil},want:poc.Quarantine},
  {name:"foreign repo",edit:func(o *poc.CleanupObservation){o.RepoID++},want:poc.Quarantine},
  {name:"foreign runner name",edit:func(o *poc.CleanupObservation){o.RunnerName="foreign"},want:poc.Quarantine},
  {name:"future runner observation",edit:func(o *poc.CleanupObservation){o.ObservedAt=now.Add(time.Second)},want:poc.Quarantine},
  {name:"wrong owner",edit:func(o *poc.CleanupObservation){o.OwnerID="other"},want:poc.Quarantine},
  {name:"wrong runner",edit:func(o *poc.CleanupObservation){o.RunnerID++},want:poc.Quarantine},
  {name:"wrong set",edit:func(o *poc.CleanupObservation){o.ScaleSetID++},want:poc.Quarantine},
  {name:"stale runner",edit:func(o *poc.CleanupObservation){o.ObservedAt=now.Add(-31*time.Second)},want:poc.Quarantine},
  {name:"stale terminal",edit:func(o *poc.CleanupObservation){o.ObservedAt=now.Add(31*time.Second)},advance:31*time.Second,want:poc.Quarantine},
 }{
  o:=observation
  if tc.edit!=nil{tc.edit(&o)}
  if j.reviewNativeCleanup(ctx,e,h,reviewedSHA,o,now.Add(tc.advance))!=tc.want{t.Errorf("cleanup review: %s",tc.name)}
 }
}

func verifyConcurrentFixture(t *testing.T,j *jobJournal,p *singleJobProbe,g *singleJobTransport,h *ownedNativeSupervisor,release,name string){
 t.Helper()
 ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel()
 st,err:=newJobEventState(p);if err!=nil{t.Fatal("event state")}
 calls,acks:=0,0
 releaseChild:=func(){if os.WriteFile(release,[]byte("done"),0600)!=nil{t.Error("fixture release")}}
 e,err:=newJobEventTransport(jobRT(func(r *http.Request)(*http.Response,error){
  calls++
  j.mu.Lock();n:=j.record;j.mu.Unlock()
  // The child cannot exit until released. First and terminal ACK must
  // actually occur during the running phase, not after full report EOF.
  if n.Phase!="native_report_started" || n.NativeReportObserved{t.Error("event outside running phase")}
  if r.Method=="DELETE"{
   acks++
   if n.NativeEventAckPending!=st.pending{t.Error("missing durable intent")}
   if name=="vertical concurrent ambiguous ACK"{releaseChild();return nil,errors.New("ambiguous")}
   if name=="vertical concurrent receipt failure"{
    if os.WriteFile(filepath.Join(j.dir,fmt.Sprintf("%06d.json",n.Sequence+1)),[]byte("{}"),0600)!=nil{t.Error("fixture collision")}
    releaseChild()
   }
   if acks==3{releaseChild()}
   return syntheticResponse(204,nil),nil
  }
  if n.NativeEventAckPending!=0 || n.NativeEventAckCursor!=st.cursor{t.Error("GET before receipt")}
  wire:=eventWire(st.cursor+1,assignedEvent(),startedEvent())
  if acks==2{wire=eventWire(st.cursor+1,completedEvent())}
  if name=="vertical concurrent unknown event"{wire=eventWire(st.cursor+1,map[string]string{"messageType":"Unknown"});releaseChild()}
  var v any;_ = json.Unmarshal(wire,&v)
  return syntheticResponse(200,v),nil
 }),g,st);if err!=nil{t.Fatal("fixture event transport")}
 // Test-only attachment, with an in-memory synthetic transport. Both
 // GetMessage and DeleteMessage traverse the actual SDK session client.
 g.mu.Lock();g.eventPhase=e;g.mu.Unlock()
 err=runConcurrentNativeEvents(ctx,j,h,e,reviewedSHA)
 want:=name=="vertical concurrent success"
 if (err==nil)!=want || h.cmd.ProcessState==nil || !h.cmd.ProcessState.Exited(){t.Fatal("concurrent completion or natural wait")}
 if !want{
  if !p.quarantined{t.Fatal("failed lifecycle not quarantined")}
  expected:=map[string]int{"vertical concurrent invalid start":0,"vertical concurrent ambiguous ACK":1,"vertical concurrent unknown event":2,"vertical concurrent missing exit":5,"vertical concurrent receipt failure":1}
  if calls!=expected[name]{t.Errorf("unexpected request count %d",calls)}
  return
 }
 if calls!=5 || acks!=3 || j.record.NativeEventAckCursor!=p.admissionMessageID+2 ||
  j.record.NativeEventAckPending!=0 || !j.record.Completed || !j.record.NativeReportObserved{t.Fatal("concurrent terminal evidence")}
 if runConcurrentNativeEvents(ctx,j,h,e,reviewedSHA)==nil || calls!=5{t.Fatal("concurrent replay")}
 // Reuse the terminal review tests with the completed concurrent path.
 verifySyntheticNativeTerminal(t,j,e,h,"vertical success")
}

func admissionFixturePermit(t *testing.T,j *jobJournal)*nativeAdmissionPermit{
 t.Helper()
 dir:=filepath.Join(journalRoot(t),"p00-job-stage.Abc12345")
 runner:=filepath.Join(dir,"job-runner");bin:=filepath.Join(runner,"bin")
 if os.Mkdir(dir,0700)!=nil || os.Mkdir(runner,0700)!=nil || os.Mkdir(bin,0700)!=nil{t.Fatal("stage fixture")}
 data:=[]byte("synthetic listener, never executed")
 sum:=sha256.Sum256(data);digest:=hex.EncodeToString(sum[:])
 if os.WriteFile(filepath.Join(bin,"Runner.Listener"),data,0700)!=nil{t.Fatal("listener fixture")}
 writeStageFixture(t,dir,"native-prepared.json",nativeStagePreparation{Version:poc.RunnerVersion,Arch:"amd64",ArchiveVerified:true,ListenerSHA:digest})
 now:=time.Now()
 a:=poc.NativeAdmissionApproval{Protocol:poc.NativeAdmissionApprovalProtocol,RepositoryID:jobProbeRepoID,
  Label:probeLabel,Commit:reviewedSHA,Stage:filepath.Base(dir),ListenerSHA:digest,SupervisorSHA:strings.Repeat("b",64),
  RunnerUID:uint32(os.Geteuid()),RunnerGID:20,IssuedUnix:now.Unix(),ExpiresUnix:now.Add(5*time.Minute).Unix()}
 permit,err:=prepareNativeAdmissionWithDigest(context.Background(),j,a,dir,digest)
 if err!=nil || permit==nil || j.record.NativeAdmissionApproval==nil{t.Fatal("fixture approval")}
 return permit
}

func verifyLifecycleFixture(t *testing.T,j *jobJournal,permit *nativeAdmissionPermit,issue jobTokenLeaseIssuer,d jobAdmissionDependencies,name string,issued *int,posts *[]string){
 t.Helper()
 ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel()
 approvals,commands,events,acks,terminalReads:=0,0,0,0,0
 release:=filepath.Join(permit.stage.path,"fixture-release")
 var cmd *exec.Cmd
 deps:=nativeLifecycleDependencies{
  admission:d,issue:issue,
  approve:func(_ context.Context,b poc.NativeJobBinding)(poc.NativeLaunchApproval,error){
   approvals++
   if j.record.NativeBinding==nil || b!=*j.record.NativeBinding || j.record.Phase!="jit_verified"{t.Error("approval before exact JIT binding")}
   now:=time.Now()
   a:=poc.NativeLaunchApproval{Protocol:poc.NativeLaunchApprovalProtocol,Binding:b,SupervisorSHA:permit.approval.SupervisorSHA,
    RunnerUID:permit.approval.RunnerUID,RunnerGID:permit.approval.RunnerGID,IssuedUnix:now.Unix(),ExpiresUnix:now.Add(time.Minute).Unix()}
   switch name{
   case "lifecycle denied":return poc.NativeLaunchApproval{},errors.New("denied")
   case "lifecycle wrong binding":a.Binding.RunID++
   case "lifecycle wrong pin":a.SupervisorSHA=strings.Repeat("c",64)
   case "lifecycle expired":a.IssuedUnix--;a.ExpiresUnix=now.Unix()
   }
   return a,nil
  },
  command:func(_ context.Context,a poc.NativeLaunchApproval)(*exec.Cmd,error){
   commands++
   if name=="lifecycle command denied"{return nil,errors.New("denied")}
   raw,_:=json.Marshal(a.Binding)
   cmd=exec.Command(os.Args[0],"-test.run=^TestNativeReportFixtureSupervisor$")
   cmd.Env=[]string{"P00_REPORT_FIXTURE=concurrent success","P00_REPORT_BINDING="+string(raw),"P00_REPORT_RELEASE="+release}
   return cmd,nil
  },
  events:jobRT(func(r *http.Request)(*http.Response,error){
   events++
   j.mu.Lock();n:=j.record;j.mu.Unlock()
   if n.Phase!="native_report_started"{t.Error("event before start or after report")}
   if r.Method=="DELETE"{
    acks++
    if n.NativeEventAckPending<=0{t.Error("missing ACK intent")}
    if acks==3{if os.WriteFile(release,[]byte("done"),0600)!=nil{t.Error("release")}}
    return syntheticResponse(204,nil),nil
   }
   if n.NativeEventAckPending!=0{t.Error("GET before receipt")}
   wire:=eventWire(n.NativeEventAckCursor+1,assignedEvent(),startedEvent())
   if acks==2{wire=eventWire(n.NativeEventAckCursor+1,completedEvent())}
   var v any;_ = json.Unmarshal(wire,&v)
   return syntheticResponse(200,v),nil
  }),
  terminal:func(_ context.Context,p *singleJobProbe,sha string)(poc.JobTerminalRead,error){
   terminalReads++
   if !j.record.NativeReportObserved || !j.record.Completed || j.record.NativeEventAckPending!=0 || sha!=reviewedSHA{t.Error("premature REST read")}
   if name=="lifecycle terminal denied"{return poc.JobTerminalRead{},errors.New("denied")}
   run:=admissionEvidence();run.Status="completed";run.Conclusion="success"
   return poc.JobTerminalRead{Run:run,RESTJobID:123,RunnerID:p.runnerID,RunnerName:p.runnerName,Label:p.label,Conclusion:run.Conclusion,ObservedAt:time.Now()},nil
  },
 }
 err:=runSingleJobLifecycle(ctx,j,permit,deps)
 want:=name=="lifecycle success"
 if (err==nil)!=want || *issued!=3 || strings.Join(*posts,",")!="create,session,dispatch,acquire,JIT" ||
  approvals!=1 || j.credential!=nil{t.Fatal("lifecycle outcome")}
 reached:=want || name=="lifecycle terminal denied"
 if reached{
  if commands!=1 || events!=5 || acks!=3 || terminalReads!=1 || cmd==nil ||
   cmd.ProcessState==nil || !cmd.ProcessState.Exited() || !j.record.NativeReportObserved ||
   (j.record.NativeRESTJobID==123)!=want{t.Fatal("incomplete lifecycle receipt")}
 }else{
  wantCommands:=0;if name=="lifecycle command denied"{wantCommands=1}
  if commands!=wantCommands || events!=0 || terminalReads!=0 || j.nativeSupervisor!=nil ||
   j.record.HandoffDelivered || j.record.Phase!="jit_verified"{t.Fatal("unapproved launch")}
 }
 if runSingleJobLifecycle(ctx,j,permit,deps)==nil || *issued!=3 || approvals!=1{t.Fatal("lifecycle replay")}
 entries,err:=os.ReadDir(j.dir);if err!=nil{t.Fatal(err)}
 for _,e:=range entries{raw,err:=os.ReadFile(filepath.Join(j.dir,e.Name()));if err!=nil || strings.Contains(string(raw),"synthetic-"){t.Fatal("credential persisted")}}
}
