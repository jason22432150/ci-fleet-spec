//go:build darwin || linux

package sdk

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "sync"
 "syscall"

 "github.com/actions/scaleset"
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
 RunID int64 `json:"run_id"`
 Label string `json:"label"`
 Commit string `json:"commit"`
 Phase string `json:"phase"`
 RequestID int64 `json:"request_id"`
 MessageID int `json:"message_id"`
 RunnerID int `json:"runner_id"`
 Assigned bool `json:"assigned"`
 Started bool `json:"started"`
 Completed bool `json:"completed"`
}

type jobJournal struct {
 mu sync.Mutex
 dir string
 record jobJournalRecord
 failed bool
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
 dir:=filepath.Join(root,activeJobDirectory)
 if err:=os.Mkdir(dir,0700);err!=nil{return nil,deny}
 // Keep the reservation even if any subsequent write fails. A restart
 // cannot reuse it. Require parent entry persistence before any mutation.
 if !privateJournalDir(dir) || syncJournalDir(root)!=nil{return nil,deny}
 j:=&jobJournal{dir:dir,record:jobJournalRecord{Version:1,RepositoryID:jobProbeRepoID,SetID:g.setID,RunID:p.runID,Label:p.label,Commit:sha}}
 next:=j.record;next.Phase="reserved"
 if err:=j.write(next);err!=nil{return nil,err}
 return j,nil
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
 return acquireSingleJobWithHooks(ctx,p,g,h,read,sha,true,
  func(m *scaleset.RunnerScaleSetMessage)error{return j.intent(ctx,p,g,sha,m)},
  func()error{return j.confirmed(ctx,p,g,sha)})
}
