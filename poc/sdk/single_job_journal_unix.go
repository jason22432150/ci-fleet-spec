//go:build darwin || linux

package sdk

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "os/exec"
 "path/filepath"
 "sync"
 "syscall"

 "github.com/actions/scaleset"
 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// P00 single-controller journal. The controller owns a private directory
// outside runner-accessible storage. Never put tokens, URLs, logs, JIT or
// arbitrary strings in records. The reserved directory is never reopened
// for writes by a restarted controller, even after terminal evidence.
// No automatic deletion/recovery. A later operator gate must reconcile it.
const activeJobDirectory = "p00-active-job"

type jobJournalRecord struct {
 Version int `json:"version"`
 Sequence int `json:"sequence"`
 RepositoryID int64 `json:"repository_id"`
 SetID int `json:"set_id"`
 APICreation bool `json:"api_creation,omitempty"`
 NativeAdmissionApproval *poc.NativeAdmissionApproval `json:"native_admission_approval,omitempty"`
 TokenExchangeAttempted bool `json:"token_exchange_attempted,omitempty"`
 TokenBundleVerified bool `json:"token_bundle_verified,omitempty"`
 SetAPIVerified bool `json:"set_api_verified,omitempty"`
 SessionRequired bool `json:"session_required,omitempty"`
 SessionAPIVerified bool `json:"session_api_verified,omitempty"`
 DispatchAPIVerified bool `json:"dispatch_api_verified,omitempty"`
 RunID int64 `json:"run_id"`
 Label string `json:"label"`
 Commit string `json:"commit"`
 Phase string `json:"phase"`
 RequestID int64 `json:"request_id"`
 MessageID int `json:"message_id"`
 RunnerID int `json:"runner_id"`
 JITAPIVerified bool `json:"jit_api_verified,omitempty"`
 NativeLaunchApprovalIntent *poc.NativeLaunchApproval `json:"native_launch_approval_intent,omitempty"`
 NativeLaunchApprovalPublished bool `json:"native_launch_approval_published,omitempty"`
 HandoffDelivered bool `json:"handoff_delivered,omitempty"`
 NativeBinding *poc.NativeJobBinding `json:"native_binding,omitempty"`
 NativeArchiveVerified bool `json:"native_archive_verified,omitempty"`
 NativeSupervisorPID int `json:"native_supervisor_pid,omitempty"`
 NativeChildPID int `json:"native_child_pid,omitempty"`
 NativeExitZero *bool `json:"native_exit_zero,omitempty"`
 NativeReportObserved bool `json:"native_report_observed,omitempty"`
 NativeEventAckPending int `json:"native_event_ack_pending,omitempty"`
 NativeEventAckCursor int `json:"native_event_ack_cursor,omitempty"`
 NativeRESTJobID int64 `json:"native_rest_job_id,omitempty"`
 NativeRESTConclusion string `json:"native_rest_conclusion,omitempty"`
 NativeRESTObservedUnixNano int64 `json:"native_rest_observed_unix_nano,omitempty"`
 Assigned bool `json:"assigned"`
 Started bool `json:"started"`
 Completed bool `json:"completed"`
}

type jobJournal struct {
 mu sync.Mutex
 dir string
 record jobJournalRecord
 failed bool
 credential *jobJITCredential // memory only; exact issued instance
 session *scaleset.MessageSessionClient // memory only; no session tokens on disk
 sessionGate *singleJobTransport
 admissionPermit *nativeAdmissionPermit // exact pre-admission plan, memory only
 nativeStage *boundNativeStage // memory-only directory identity
 nativeApprovedCommand *exec.Cmd // exact approved command, memory only
 nativeSupervisor *ownedNativeSupervisor // exact process and report pipe, memory only
 nativeEvents *jobEventTransport // exact event state, memory only
}

func privateJournalDir(name string)bool{
 if !filepath.IsAbs(name) || filepath.Clean(name)!=name{return false}
 canonical,err:=filepath.EvalSymlinks(name)
 if err!=nil || canonical!=name{return false}
 info,err:=os.Lstat(name)
 if err!=nil || !info.IsDir() || info.Mode().Perm()!=0700{return false}
 st,ok:=info.Sys().(*syscall.Stat_t)
 return ok && int(st.Uid)==os.Geteuid()
}

func syncJournalDir(name string)error{
 d,err:=os.Open(name)
 if err!=nil{return errors.New("journal directory open failed")}
 defer d.Close()
 if err=d.Sync();err!=nil{return errors.New("journal directory sync failed")}
 return nil
}

// Reserve before the acquisition attempt on an already verified set/run.
// This is not yet a reservation before scale-set creation/workflow dispatch.
// The trusted parent must be precreated and inaccessible to runner identity.
func reserveJobJournal(root string,p *singleJobProbe,g *singleJobTransport,sha string)(*jobJournal,error){
 deny:=errors.New("job reservation unavailable; retain existing state")
 if !privateJournalDir(root) || p==nil || g==nil || p.attempted || p.quarantined ||
  p.runID<=0 || g.setID<=0 || p.label!=g.label || !jobProbeLabel.MatchString(p.label) || !jobSHA.MatchString(sha){return nil,deny}
 return createJobSlot(root,jobJournalRecord{Version:1,RepositoryID:jobProbeRepoID,SetID:g.setID,RunID:p.runID,Label:p.label,Commit:sha,Phase:"reserved"})
}

// Shared exclusive slot for the offline pre-creation path and existing tests.
func createJobSlot(root string,record jobJournalRecord)(*jobJournal,error){
 deny:=errors.New("job reservation unavailable; retain existing state")
 if !privateJournalDir(root){return nil,deny}
 dir:=filepath.Join(root,activeJobDirectory)
 if err:=os.Mkdir(dir,0700);err!=nil{return nil,deny}
 if !privateJournalDir(dir) || syncJournalDir(root)!=nil{return nil,deny}
 j:=&jobJournal{dir:dir,record:record}
 if err:=j.write(record);err!=nil{return nil,err}
 return j,nil
}

// Offline pre-creation reservation. No API calls are implemented here.
// A controller must reserve before creating a set or dispatching a run.
func reserveBeforeCreation(root,label,sha string)(*jobJournal,error){
 if !jobProbeLabel.MatchString(label) || !jobSHA.MatchString(sha){
  return nil,errors.New("invalid pre-creation identity")
 }
 return createJobSlot(root,jobJournalRecord{Version:1,RepositoryID:jobProbeRepoID,Label:label,Commit:sha,Phase:"pre_create"})
}

// Intent is durable before an external mutation. Confirmation is a separate
// step and must be supplied by a future authenticated API adapter.
// No retry or resume path is exposed; unknown results retain the slot.
func(j *jobJournal)creationStep(ctx context.Context,phase string,setID int,runID int64)error{
 j.mu.Lock();defer j.mu.Unlock()
 deny:=errors.New("creation journal transition denied")
 if ctx.Err()!=nil || j.failed{return deny}
 n:=j.record
 // The caller-ID fixture path cannot advance an authenticated creation.
 if n.APICreation{return deny}
 switch phase{
 case "create_intent":
  if n.Phase!="pre_create" || setID!=0 || runID!=0{return deny}
 case "set_created":
  if n.Phase!="create_intent" || setID<=0 || runID!=0{return deny}
  n.SetID=setID
 case "dispatch_intent":
  if n.Phase!="set_created" || setID!=n.SetID || runID!=0{return deny}
 case "reserved":
  if n.Phase!="dispatch_intent" || setID!=n.SetID || runID<=0{return deny}
  n.RunID=runID
 default:return deny
 }
 n.Phase=phase
 return j.write(n)
}

// Called with j.mu held, or during initial construction. Every record is
// exclusive, append-only and synced, then its directory is synced. Partial
// or ambiguous writes are sticky failures; never overwrite or replay.
func(j *jobJournal)write(next jobJournalRecord)error{
 deny:=errors.New("job journal persistence failed; retain reservation")
 if j.failed{return deny}
 j.failed=true
 if !privateJournalDir(j.dir){return deny}
 next.Sequence=j.record.Sequence+1
 raw,err:=json.Marshal(next)
 if err!=nil || len(raw)>4096{return deny}
 path:=filepath.Join(j.dir,fmt.Sprintf("%06d.json",next.Sequence))
 file,err:=os.OpenFile(path,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
 if err!=nil{return deny}
 n,err:=file.Write(append(raw,'\n'))
 if err==nil && n!=len(raw)+1{err=errors.New("short journal write")}
 if err==nil{err=file.Sync()}
 closeErr:=file.Close()
 if err!=nil || closeErr!=nil || syncJournalDir(j.dir)!=nil{return deny}
 j.record=next
 j.failed=false
 return nil
}

func(j *jobJournal)identity(p *singleJobProbe,g *singleJobTransport,sha string)bool{
 return p!=nil && g!=nil && !p.quarantined && j.record.RunID==p.runID &&
  j.record.Label==p.label && j.record.Label==g.label && j.record.SetID==g.setID &&
  j.record.Commit==sha
}

func(j *jobJournal)intent(ctx context.Context,p *singleJobProbe,g *singleJobTransport,sha string,m *scaleset.RunnerScaleSetMessage)error{
 j.mu.Lock();defer j.mu.Unlock()
 if ctx.Err()!=nil || j.failed || j.record.Phase!="reserved" || !j.identity(p,g,sha) ||
  p.attempted || m==nil || m.MessageID<=0 || len(m.JobAvailableMessages)!=1 ||
  m.JobAvailableMessages[0]==nil || !p.matches(m.JobAvailableMessages[0].JobMessageBase){
  return errors.New("job acquisition intent denied")
 }
 n:=j.record;n.Phase="acquire_intent";n.RequestID=m.JobAvailableMessages[0].RunnerRequestID;n.MessageID=m.MessageID
 return j.write(n)
}
func(j *jobJournal)confirmed(ctx context.Context,p *singleJobProbe,g *singleJobTransport,sha string)error{
 j.mu.Lock();defer j.mu.Unlock()
 if ctx.Err()!=nil || j.failed || j.record.Phase!="acquire_intent" || !j.identity(p,g,sha) ||
  p.requestID!=j.record.RequestID || p.admissionMessageID!=j.record.MessageID || !g.acquisitionConfirmed(p){
  return errors.New("job acquisition confirmation denied")
 }
 n:=j.record;n.Phase="acquired"
 return j.write(n)
}

// This records processed/ACK intent, NOT a successful ACK. A crash before
// or after DELETE leaves the outcome unknown, and cannot reopen the journal.
func(j *jobJournal)checkpoint(ctx context.Context,p *singleJobProbe,g *singleJobTransport,sha string,cp jobEventCheckpoint)error{
 j.mu.Lock();defer j.mu.Unlock()
 if ctx.Err()!=nil || j.failed || !j.identity(p,g,sha) || !g.acquisitionConfirmed(p) ||
  p.runnerID<=0 || p.runnerName!="fleet-p00-jit-"+p.label[len("ci-fleet-p00-job-"):] ||
  cp.RunID!=j.record.RunID || cp.RequestID!=j.record.RequestID ||
  cp.MessageID<=0 || cp.Started!=p.started || cp.Completed!=p.completed ||
  (cp.Started && !cp.Assigned) || (cp.Completed && !cp.Started){
  return errors.New("job checkpoint denied")
 }
 // API-backed jobs must not acknowledge before the future durable native
 // launch and handoff gate is integrated. Legacy fixtures remain isolated.
 if j.record.APICreation{return errors.New("API job launch gate not integrated")}
 switch j.record.Phase{
 case "acquired":
  if cp.MessageID!=j.record.MessageID || cp.Assigned || cp.Started || cp.Completed{return errors.New("initial checkpoint denied")}
 case "ack_intent":
  if cp.MessageID<=j.record.MessageID || j.record.RunnerID!=p.runnerID ||
   (j.record.Assigned && !cp.Assigned) || (j.record.Started && !cp.Started) || j.record.Completed{
   return errors.New("nonmonotonic checkpoint denied")
  }
 default:return errors.New("job checkpoint phase denied")
 }
 n:=j.record;n.Phase="ack_intent";n.MessageID=cp.MessageID;n.RunnerID=p.runnerID
 n.Assigned=cp.Assigned;n.Started=cp.Started;n.Completed=cp.Completed
 return j.write(n)
}

// Bind the actual disk checkpoint to the existing ACK boundary. The caller
// must still use e.ack, which checks the pending cursor before this callback.
func(j *jobJournal)saver(p *singleJobProbe,g *singleJobTransport,sha string)saveJobCheckpoint{
 return func(ctx context.Context,cp jobEventCheckpoint)error{return j.checkpoint(ctx,p,g,sha,cp)}
}

func acquireSingleJobJournaled(ctx context.Context,p *singleJobProbe,g *singleJobTransport,h singleJobSession,read jobProvenanceReader,sha string,j *jobJournal)error{
 if j==nil{return errors.New("durable job reservation required")}
 j.mu.Lock()
 if j.record.SessionRequired || j.record.SessionAPIVerified {
  if j.failed || j.record.Phase!="reserved" || !j.record.SessionAPIVerified || !j.record.DispatchAPIVerified ||
   !j.identity(p,g,sha) || g!=j.sessionGate || j.session==nil || h!=j.session ||
   !g.matchesSession(j.session.Session()){
   j.mu.Unlock();return errors.New("journal-bound session required")
  }
 }
 j.mu.Unlock()
 return acquireSingleJobWithHooks(ctx,p,g,h,read,sha,true,
  func(m *scaleset.RunnerScaleSetMessage)error{return j.intent(ctx,p,g,sha,m)},
  func()error{return j.confirmed(ctx,p,g,sha)})
}
