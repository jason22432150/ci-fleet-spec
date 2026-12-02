//go:build darwin || linux

package sdk

import (
 "context"
 "errors"
 "os"
 "os/user"
 "path/filepath"
 "runtime"
 "strconv"
 "syscall"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// Read-only check of the fixed local evidence parent. An existing slot or
// approval is a conflict, not permission to remove or reuse it.
func readinessSlotAvailable(root,stage string)bool{
 if !privateJournalDir(root) || !poc.NativeStageNameValid(stage){return false}
 for _,name:=range []string{activeJobDirectory,stage,stage+".approval.json"}{
  if _,err:=os.Lstat(filepath.Join(root,name));!os.IsNotExist(err){return false}
 }
 return true
}
func inspectReadinessStage(path string,uid int,digest string)error{
 deny:=errors.New("prepared native stage or Listener not verified")
 if !poc.NativeStageNameValid(filepath.Base(path)) || !validSupervisorDigest(digest){return deny}
 info,err:=stageInfo(path,uid)
 if err!=nil{return deny}
 stage:=&boundNativeStage{path:path,uid:uid,identity:info,binding:poc.NativeJobBinding{Stage:filepath.Base(path),ListenerSHA:digest}}
 stage.listener,err=stage.inspectListener()
 if err!=nil || !stage.fresh(){return deny}
 return nil
}

// Accept only a finite regular local archive with exactly the pinned size.
// The final component is opened without following symlinks or blocking
// on a FIFO. The full compressed stream is independently pinned while
// parsing, and no bytes are extracted or executed. No secrets are output.
func readReadinessArchive(path string)(string,error){
 deny:=errors.New("official pinned archive not verified")
 if !filepath.IsAbs(path) || filepath.Clean(path)!=path{return "",deny}
 canonical,err:=filepath.EvalSymlinks(path)
 if err!=nil || canonical!=path{return "",deny}
 pkg,err:=poc.PinnedRunnerPackage("darwin","amd64")
 if err!=nil{return "",deny}
 before,err:=os.Lstat(path)
 if err!=nil || !before.Mode().IsRegular() || before.Size()!=pkg.Size{return "",deny}
 fd,err:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
 if err!=nil{return "",deny}
 f:=os.NewFile(uintptr(fd),path);defer f.Close()
 opened,err:=f.Stat()
 if err!=nil || !sameNativeListenerFile(before,opened){return "",deny}
 digest,err:=poc.DerivePinnedMacX64ListenerDigest(f)
 if err!=nil{return "",deny}
 after,err:=f.Stat();current,pathErr:=os.Lstat(path)
 if err!=nil || pathErr!=nil || !sameNativeListenerFile(opened,after) || !sameNativeListenerFile(opened,current){return "",deny}
 return digest,nil
}

// InspectNativeReadiness does not create a journal, mint credentials,
// call GitHub, issue an approval, launch any process or mutate files.
// The expected supervisor digest must be supplied independently by the
// operator, not obtained from the binary during this check.
func InspectNativeReadiness(ctx context.Context,stage,supervisorSHA,archive string)(NativeReadiness,error){
 var v NativeReadiness
 if ctx.Err()!=nil || runtime.GOOS!="darwin" || runtime.GOARCH!="amd64" ||
  os.Getuid()!=0 || os.Geteuid()!=0{return v,errors.New("readiness requires operator-invoked root Intel Mac")}
 if !poc.NativeStageNameValid(stage) || !validSupervisorDigest(supervisorSHA){return v,errors.New("invalid stage name or supervisor pin")}
 u,err:=user.Lookup("cifleet")
 if err!=nil || u.Username!="cifleet" || u.HomeDir!=nativeRunnerHome{return v,errors.New("dedicated runner account unavailable")}
 uid,e1:=strconv.ParseUint(u.Uid,10,31);gid,e2:=strconv.ParseUint(u.Gid,10,31)
 if e1!=nil || e2!=nil || uid==0 || gid==0 || gid==80{return v,errors.New("invalid runner identity")}
 groups,err:=u.GroupIds()
 if err!=nil{return v,errors.New("runner groups unavailable")}
 for _,g:=range groups{if g=="0" || g=="80"{return v,errors.New("privileged runner group denied")}}
 v.HostVerified=true;v.RunnerUID=int(uid);v.RunnerGID=int(gid);v.Stage=stage
 if !trustedSupervisorAncestors(trustedNativeSupervisorPath) ||
  verifySupervisorBinary(trustedNativeSupervisorPath,supervisorSHA,0)!=nil ||
  !trustedSupervisorAncestors(trustedNativeSupervisorPath){return v,errors.New("installed supervisor pin not verified")}
 v.SupervisorPinVerified=true;v.SupervisorSHA=supervisorSHA
 if !readinessSlotAvailable(poc.NativeSupervisorEvidenceRoot,stage){return v,errors.New("protected evidence slot unavailable; retain existing data")}
 v.EvidenceSlotAvailable=true
 digest,err:=readReadinessArchive(archive)
 if err!=nil || ctx.Err()!=nil{return v,errors.New("official archive not verified")}
 v.ArchiveVerified=true;v.ListenerSHA=digest
 if inspectReadinessStage(filepath.Join(nativeRunnerHome,stage),int(uid),digest)!=nil ||
  !readinessSlotAvailable(poc.NativeSupervisorEvidenceRoot,stage) || ctx.Err()!=nil{return v,errors.New("prepared stage or evidence slot not verified")}
 v.ListenerVerified=true
 return v,nil
}
