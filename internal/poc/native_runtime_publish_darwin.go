//go:build darwin

package poc

import (
 "bytes"
 "context"
 "errors"
 "io"
 "os"
 "path/filepath"
 "runtime"
 "syscall"
 "time"
)

// Exact, already published nonsecret operator approval. The installed
// supervisor must independently verify its executable digest and approval
// provenance before calling the publication adapter. Matching bytes do not
// constitute consent by themselves. No path from this API to the CLI.
func verifyRuntimePublicationApproval(ctx context.Context,parent string,a NativeLaunchApproval,digest string,owner nativeRuntimeOwner,now time.Time,uid int)bool{
 if !owner.valid() || !a.Matches(a.Binding,digest,uint32(owner.uid),uint32(owner.gid),now) ||
  ctx.Err()!=nil || uid!=os.Geteuid() || !filepath.IsAbs(parent) || filepath.Clean(parent)!=parent{return false}
 canonical,err:=filepath.EvalSymlinks(parent)
 if err!=nil || canonical!=parent{return false}
 info,err:=os.Lstat(parent)
 if err!=nil || info.Mode()!=os.ModeDir|0700{return false}
 st,ok:=info.Sys().(*syscall.Stat_t)
 if !ok || int(st.Uid)!=uid{return false}
 want,err:=EncodeNativeLaunchApproval(a)
 if err!=nil{return false}
 path:=filepath.Join(parent,a.Binding.Stage+".approval.json")
 valid:=func(info os.FileInfo)bool{
  if info==nil || info.Mode()!=0600 || info.Size()!=int64(len(want)){return false}
  st,ok:=info.Sys().(*syscall.Stat_t)
  return ok && int(st.Uid)==uid && st.Nlink==1
 }
 initial,err:=os.Lstat(path)
 if err!=nil || !valid(initial) || !inspectNativeRuntimeACL(ctx,path,"cifleet",""){return false}
 fd,err:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
 if err!=nil{return false}
 f:=os.NewFile(uintptr(fd),path);defer f.Close()
 before,err:=f.Stat()
 if err!=nil || !valid(before) || !sameTreeFile(initial,before){return false}
 raw,err:=io.ReadAll(io.LimitReader(f,int64(len(want))+1))
 if err!=nil || !bytes.Equal(raw,want){return false}
 after,err:=f.Stat();current,pathErr:=os.Lstat(path)
 parentAfter,parentErr:=os.Lstat(parent)
 return err==nil && pathErr==nil && parentErr==nil &&
  valid(after) && valid(current) && sameTreeFile(before,after) && sameTreeFile(before,current) &&
  sameTreeFile(info,parentAfter) && ctx.Err()==nil
}

// First P00 publication accepts exactly one reserved stage in the real
// runtime namespace. Previously published or unknown siblings require
// operator recovery, never automatic removal or UID reuse.
func nativeRuntimeSingleStage(namespace,stage string)bool{
 if !NativeStageNameValid(stage){return false}
 d,err:=os.Open(namespace)
 if err!=nil{return false}
 defer d.Close()
 entries,err:=d.ReadDir(2)
 if err!=nil && err!=io.EOF{return false}
 return len(entries)==1 && entries[0].Name()==stage && entries[0].IsDir()
}

// PublishNativeRuntimeCandidate is an internal-library production-shaped
// adapter, not exposed by a command or currently called by the supervisor.
// Caller must have explicit operator approval and independently verify the
// installed supervisor digest. This grants only the fixed selected stage,
// never evidence/ancestors, and accepts no credential data.
// Zero matching UID processes is only a negative diagnostic gate; it does
// not prove containment or authorize launch/reuse. Any failure after the
// durable reservation retains state. No rollback, restart or execution.
func PublishNativeRuntimeCandidate(ctx context.Context,b NativeJobBinding,archive io.Reader,a NativeLaunchApproval,supervisorSHA string)error{
 deny:=errors.New("native runtime publication denied; retain reservation")
 owner:=nativeRuntimeOwner{int(a.RunnerUID),int(a.RunnerGID)}
 if runtime.GOARCH!="amd64" || os.Getuid()!=0 || os.Geteuid()!=0 ||
  !b.Valid() || archive==nil || ctx.Err()!=nil ||
  !a.Matches(b,supervisorSHA,a.RunnerUID,a.RunnerGID,time.Now()) ||
  !nativeRuntimeAccountMatches("cifleet",owner){return deny}
 exe,err:=os.Executable()
 if err!=nil || exe!=NativeSupervisorInstallPath{return deny}
 // Never use the caller's deadline to extend an expiring approval.
 bounded,cancel:=context.WithDeadline(ctx,time.Unix(a.ExpiresUnix,0));defer cancel()
 namespace,evidence:=NativeSupervisorRuntimeRoot,NativeSupervisorEvidenceRoot
 if !verifyNativeRuntimeAncestors(bounded,namespace,0755) ||
  !verifyNativeRuntimeAncestors(bounded,evidence,0700){return deny}
 allowed:=func()bool{
  if bounded.Err()!=nil || !a.Matches(b,supervisorSHA,a.RunnerUID,a.RunnerGID,time.Now()) ||
   !nativeRuntimeAccountMatches("cifleet",owner) || !nativeRuntimeSingleStage(namespace,b.Stage) ||
   !verifyRuntimePublicationApproval(bounded,evidence,a,supervisorSHA,owner,time.Now(),0){return false}
  observation,err:=ObserveNativeUID(uint64(owner.uid))
  return err==nil && observation.Valid() && observation.MatchingProcesses==0 &&
   bounded.Err()==nil && time.Now().Before(time.Unix(a.ExpiresUnix,0))
 }
 if !allowed(){return deny}
 m,err:=DerivePinnedMacX64RunnerManifest(archive)
 if err!=nil || m.ListenerDigest()!=b.ListenerSHA || bounded.Err()!=nil{return deny}
 if configureNativeRuntimeACLAt(bounded,m,namespace,evidence,b.Stage,"cifleet",owner,allowed)!=nil{return deny}
 return nil
}
