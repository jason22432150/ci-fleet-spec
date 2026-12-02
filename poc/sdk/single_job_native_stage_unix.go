//go:build darwin || linux

package sdk

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"
 "syscall"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// A trusted local controller dependency must choose the canonical stage,
// expected runner UID and pinned archive reader. Reading
// runner-owned files is NOT authentication against that UID. No launcher,
// PID signalling, remote access or ACK is exposed by this adapter.
type boundNativeStage struct {
 path string
 uid int
 identity os.FileInfo
 listener *nativeListenerIdentity
 binding poc.NativeJobBinding
}
type nativeStagePreparation struct{
 Version string `json:"version"`
 Arch string `json:"arch"`
 ArchiveVerified bool `json:"archive_verified"`
 ListenerSHA string `json:"listener_sha256"`
}
func stageOwner(info os.FileInfo,uid int)bool{
 if info==nil{return false}
 st,ok:=info.Sys().(*syscall.Stat_t)
 return ok && int(st.Uid)==uid
}
func stageInfo(path string,uid int)(os.FileInfo,error){
 deny:=errors.New("native stage identity unavailable")
 if uid<=0 || !filepath.IsAbs(path) || filepath.Clean(path)!=path{return nil,deny}
 canonical,err:=filepath.EvalSymlinks(path)
 if err!=nil || canonical!=path{return nil,deny}
 info,err:=os.Lstat(path)
 if err!=nil || !info.IsDir() || info.Mode()!=os.ModeDir|0700 || !stageOwner(info,uid){return nil,deny}
 return info,nil
}
func(s *boundNativeStage)same()bool{
 if s==nil || s.identity==nil{return false}
 now,err:=stageInfo(s.path,s.uid)
 return err==nil && os.SameFile(s.identity,now)
}
func(s *boundNativeStage)read(name string,out any)error{
 deny:=errors.New("native stage evidence invalid or unavailable")
 switch name{
 case "native-prepared.json","native-launch-intent.json","native-started.json","native-result.json":
 default:return deny
 }
 if !s.same(){return deny}
 path:=filepath.Join(s.path,name)
 // O_NONBLOCK prevents a substituted FIFO from blocking; O_NOFOLLOW
 // refuses the final symlink. The parent path is rechecked before/after.
 // This is not a descriptor-relative traversal of all ancestor components.
 fd,err:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
 if err!=nil{return deny}
 f:=os.NewFile(uintptr(fd),path)
 defer f.Close()
 valid:=func(info os.FileInfo)bool{
  if info==nil || info.Mode()!=0600 || !stageOwner(info,s.uid) || info.Size()<=0 || info.Size()>1024{return false}
  st,ok:=info.Sys().(*syscall.Stat_t)
  return ok && st.Nlink==1
 }
 before,err:=f.Stat()
 if err!=nil || !valid(before){return deny}
 raw,err:=io.ReadAll(io.LimitReader(f,1025))
 if err!=nil || int64(len(raw))!=before.Size() || len(raw)>1024{return deny}
 after,err:=f.Stat()
 current,pathErr:=os.Lstat(path)
 if err!=nil || pathErr!=nil || !valid(after) || !valid(current) ||
  !os.SameFile(before,after) || !os.SameFile(before,current) ||
  after.Size()!=before.Size() || current.Size()!=before.Size() ||
  !after.ModTime().Equal(before.ModTime()) || !current.ModTime().Equal(before.ModTime()) || !s.same(){return deny}
 dec:=json.NewDecoder(bytes.NewReader(raw));dec.DisallowUnknownFields()
 if dec.Decode(out)!=nil{return deny}
 var extra any
 if dec.Decode(&extra)!=io.EOF{return deny}
 return nil
}
func(s *boundNativeStage)fresh()bool{
 if !s.same() || !s.verifyListener(){return false}
 var prep nativeStagePreparation
 if s.read("native-prepared.json",&prep)!=nil || prep.Version!=poc.RunnerVersion ||
  prep.Arch!="amd64" || !prep.ArchiveVerified || prep.ListenerSHA!=s.binding.ListenerSHA{return false}
 for _,name:=range []string{"native-launch-intent.json","native-started.json","native-result.json"}{
  if _,err:=os.Lstat(filepath.Join(s.path,name));!os.IsNotExist(err){return false}
 }
 return s.same()
}
func(j *jobJournal)nativeStageReadyLocked()bool{
 return (!j.record.SessionRequired || j.record.NativeArchiveVerified) &&
  j.nativeStage!=nil && j.record.NativeBinding!=nil &&
  j.nativeStage.binding==*j.record.NativeBinding && j.nativeStage.fresh()
}

// Bind the selected stage before any credential is handed off. No existing
// native intent/start/result is accepted as a fresh stage. The independent
// archive reader and uid are trusted local controller dependencies.
// The actual archive hash and size are fixed by the compiled-in pin.
func bindSingleJobNativeStage(ctx context.Context,j *jobJournal,p *singleJobProbe,g *singleJobTransport,sha,path string,uid int,archive io.Reader,approved bool)error{
 deny:=errors.New("native pinned archive binding denied")
 if ctx.Err()!=nil || !approved || j==nil || p==nil || g==nil || archive==nil{return deny}
 digest,err:=poc.DerivePinnedMacX64ListenerDigest(archive)
 if err!=nil || ctx.Err()!=nil{return deny}
 return bindSingleJobNativeStageWithDigest(ctx,j,p,g,sha,path,uid,digest,true,approved)
}

// Internal commit boundary; archiveVerified is set only after the pinned
// stream verifier returns. Isolated synthetic tests substitute this proof
// using fixtures; the production-facing adapter does not accept raw digests.
func bindSingleJobNativeStageWithDigest(ctx context.Context,j *jobJournal,p *singleJobProbe,g *singleJobTransport,sha,path string,uid int,digest string,archiveVerified,approved bool)error{
 deny:=errors.New("native stage binding denied")
 if j==nil || p==nil || g==nil || !approved{return deny}
 j.mu.Lock();defer j.mu.Unlock()
 n:=j.record
 if ctx.Err()!=nil || j.failed || n.Phase!="jit_verified" || !n.APICreation || !n.SetAPIVerified ||
  !n.DispatchAPIVerified || !n.JITAPIVerified || n.HandoffDelivered ||
  n.NativeBinding!=nil || j.nativeStage!=nil || j.credential==nil ||
  (n.SessionRequired && !archiveVerified) ||
  !j.identity(p,g,sha) || !g.acquisitionConfirmed(p) || p.started || p.completed ||
  n.RunnerID!=p.runnerID || n.RequestID!=p.requestID || n.MessageID!=p.admissionMessageID{return deny}
 b:=poc.NativeJobBinding{RepositoryID:n.RepositoryID,SetID:n.SetID,RunID:n.RunID,RequestID:n.RequestID,
  RunnerID:n.RunnerID,Label:n.Label,Commit:n.Commit,Stage:filepath.Base(path),ListenerSHA:digest}
 if !b.Valid(){return deny}
 var stage *boundNativeStage
 if n.NativeAdmissionApproval!=nil{
  permit:=j.admissionPermit
  if !archiveVerified || !j.admissionReadyLocked(permit) ||
   permit.stage.path!=path || permit.stage.uid!=uid ||
   permit.approval.ListenerSHA!=digest{return deny}
  // Keep the original inode identities, not a newly selected stage.
  selected:=*permit.stage;selected.binding=b;stage=&selected
 }else{
  // Existing isolated component fixtures; no production CLI.
  info,err:=stageInfo(path,uid)
  if err!=nil{return deny}
  stage=&boundNativeStage{path:path,uid:uid,identity:info,binding:b}
  listener,err:=stage.inspectListener()
  if err!=nil{return deny}
  stage.listener=listener
 }
 if !stage.fresh() || ctx.Err()!=nil{return deny}
 n.NativeBinding=&b;n.NativeArchiveVerified=archiveVerified
 if j.write(n)!=nil{return deny}
 j.nativeStage=stage
 return nil
}

// Observe only the fixed stage chosen before handoff. Expected PID must
// originate from the future trusted launcher, not from stage JSON. Records
// are untrusted observations: no current PID identity/containment or remote
// readiness proof. Missing or ambiguous evidence retains the reservation;
// the caller may read again, but cannot restart or issue another credential.
func observeSingleJobNativeStart(ctx context.Context,j *jobJournal,supervisorPID int)error{
 deny:=errors.New("native start evidence not verified; retain reservation")
 if j==nil{return deny}
 j.mu.Lock();defer j.mu.Unlock()
 n:=j.record;s:=j.nativeStage
 if ctx.Err()!=nil || j.failed || n.Phase!="handoff_delivered" || !n.HandoffDelivered ||
  n.NativeBinding==nil || s==nil || s.binding!=*n.NativeBinding || n.NativeSupervisorPID!=0{return deny}
 var intent poc.NativeJobIntent;var started poc.NativeJobStarted
 if s.read("native-launch-intent.json",&intent)!=nil || s.read("native-started.json",&started)!=nil ||
  !poc.MatchesNativeJobStart(s.binding,supervisorPID,intent,started) || ctx.Err()!=nil{return deny}
 n.Phase="native_start_observed";n.NativeSupervisorPID=supervisorPID;n.NativeChildPID=started.ChildPID
 return j.write(n)
}
func observeSingleJobNativeExit(ctx context.Context,j *jobJournal)error{
 deny:=errors.New("native exit evidence not verified; retain reservation")
 if j==nil{return deny}
 j.mu.Lock();defer j.mu.Unlock()
 n:=j.record;s:=j.nativeStage
 if ctx.Err()!=nil || j.failed || n.Phase!="native_start_observed" || !n.HandoffDelivered ||
  n.NativeBinding==nil || s==nil || s.binding!=*n.NativeBinding || n.NativeExitZero!=nil{return deny}
 var intent poc.NativeJobIntent;var started poc.NativeJobStarted;var exited poc.NativeJobExited
 if s.read("native-launch-intent.json",&intent)!=nil || s.read("native-started.json",&started)!=nil ||
  s.read("native-result.json",&exited)!=nil || started.ChildPID!=n.NativeChildPID ||
  !poc.MatchesNativeJobExit(s.binding,n.NativeSupervisorPID,intent,started,exited) || ctx.Err()!=nil{return deny}
 n.Phase="native_exit_observed";zero:=exited.Process.ExitZero;n.NativeExitZero=&zero
 return j.write(n)
}
