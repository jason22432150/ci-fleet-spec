//go:build darwin

package poc

import (
 "context"
 "errors"
 "io"
 "os"
 "path/filepath"
 "runtime"
 "syscall"
)

// Fixed, read-only diagnostic. False means not verified, not necessarily
// absent. No aggregate "ready" flag: this observation is not a permit.
type NativeRuntimeHostObservation struct {
 RuntimeExists bool `json:"runtime_exists"`
 RuntimeAncestorPolicyVerified bool `json:"runtime_ancestor_policy_verified"`
 EvidenceAncestorPolicyVerified bool `json:"evidence_ancestor_policy_verified"`
 SupervisorACLVerified bool `json:"supervisor_acl_verified"`
 RuntimeEmptyVerified bool `json:"runtime_empty_verified"`
 PublicationSlotAbsentVerified bool `json:"publication_slot_absent_verified"`
 RunnerIdentityVerified bool `json:"runner_identity_verified"`
 UIDSnapshot *NativeUIDObservation `json:"uid_snapshot,omitempty"`
 LiveLaunchEnabled bool `json:"live_launch_enabled"`
}

// Check an empty directory without enumerating arbitrary contents or
// following the final component. Caller validates protected ancestors.
// Observation only, not a reservation or protection against future writes.
func nativeRuntimeEmptyDirectory(ctx context.Context,path string,uid int)bool{
 if ctx.Err()!=nil || !filepath.IsAbs(path) || filepath.Clean(path)!=path || uid!=os.Geteuid(){return false}
 canonical,err:=filepath.EvalSymlinks(path)
 if err!=nil || canonical!=path{return false}
 valid:=func(info os.FileInfo)bool{
  if info==nil || info.Mode()!=os.ModeDir|0755{return false}
  st,ok:=info.Sys().(*syscall.Stat_t)
  return ok && int(st.Uid)==uid
 }
 initial,err:=os.Lstat(path)
 if err!=nil || !valid(initial){return false}
 fd,err:=syscall.Open(path,syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,0)
 if err!=nil{return false}
 f:=os.NewFile(uintptr(fd),path);defer f.Close()
 before,err:=f.Stat()
 if err!=nil || !valid(before) || !sameTreeFile(initial,before){return false}
 entries,err:=f.ReadDir(1)
 if err!=io.EOF || len(entries)!=0{return false}
 after,err:=f.Stat();current,pathErr:=os.Lstat(path)
 return err==nil && pathErr==nil && valid(after) && valid(current) &&
  sameTreeFile(before,after) && sameTreeFile(before,current) && ctx.Err()==nil
}

// Only the installed Intel supervisor may call this fixed diagnostic.
// The command's caller checks the executable metadata. No creation,
// chmod, ACL grant, configuration, JIT, signal, or remote request.
func ObserveNativeRuntimeHost(ctx context.Context,runnerUID,runnerGID int)(NativeRuntimeHostObservation,error){
 var v NativeRuntimeHostObservation
 deny:=errors.New("native runtime host observation unavailable")
 owner:=nativeRuntimeOwner{runnerUID,runnerGID}
 if runtime.GOARCH!="amd64" || os.Getuid()!=0 || os.Geteuid()!=0 || ctx.Err()!=nil ||
  !nativeRuntimeAccountMatches("cifleet",owner){return v,deny}
 exe,err:=os.Executable()
 if err!=nil || exe!=NativeSupervisorInstallPath{return v,deny}
 return observeNativeRuntimeHost(ctx,owner)
}

// Shared fixed read-only observation. Entry points enforce distinct
// executable trust policies; the diagnostic never becomes a supervisor.
func observeNativeRuntimeHost(ctx context.Context,owner nativeRuntimeOwner)(NativeRuntimeHostObservation,error){
 var v NativeRuntimeHostObservation
 deny:=errors.New("native runtime host observation unavailable")
 if ctx.Err()!=nil || !nativeRuntimeAccountMatches("cifleet",owner){return v,deny}
 v.RunnerIdentityVerified=true
 info,err:=os.Lstat(NativeSupervisorRuntimeRoot)
 v.RuntimeExists=err==nil && info!=nil
 v.RuntimeAncestorPolicyVerified=verifyNativeRuntimeAncestors(ctx,NativeSupervisorRuntimeRoot,0755)
 v.EvidenceAncestorPolicyVerified=verifyNativeRuntimeAncestors(ctx,NativeSupervisorEvidenceRoot,0700)
 v.SupervisorACLVerified=inspectNativeRuntimeACL(ctx,NativeSupervisorInstallPath,"cifleet","")
 if v.RuntimeAncestorPolicyVerified{
  v.RuntimeEmptyVerified=nativeRuntimeEmptyDirectory(ctx,NativeSupervisorRuntimeRoot,0)
 }
 if v.EvidenceAncestorPolicyVerified{
  _,err:=os.Lstat(filepath.Join(NativeSupervisorEvidenceRoot,nativeRuntimePublicationSlot))
  v.PublicationSlotAbsentVerified=os.IsNotExist(err)
 }
 observation,err:=ObserveNativeUID(uint64(owner.uid))
 if err==nil && observation.Valid(){v.UIDSnapshot=&observation}
 if ctx.Err()!=nil || !nativeRuntimeAccountMatches("cifleet",owner){return NativeRuntimeHostObservation{},deny}
 return v,nil
}
