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

// The fixed production path, pinned archive and exact nonsecret job
// binding are required. This read-only check is not a launch permit:
// actual JIT compatibility, effective access and process containment
// remain separate gates. No CLI caller and no ACL mutation.
func VerifyNativePublishedRuntime(ctx context.Context,b NativeJobBinding,archive io.Reader,runnerUID,runnerGID int)error{
 deny:=errors.New("protected runtime launch candidate not verified")
 owner:=nativeRuntimeOwner{runnerUID,runnerGID}
 if runtime.GOARCH!="amd64" || os.Getuid()!=0 || os.Geteuid()!=0 ||
  !b.Valid() || archive==nil || ctx.Err()!=nil || !nativeRuntimeAccountMatches("cifleet",owner){return deny}
 if !verifyNativeRuntimeAncestors(ctx,NativeSupervisorRuntimeRoot,0755) ||
  !verifyNativeRuntimeAncestors(ctx,NativeSupervisorEvidenceRoot,0700){return deny}
 m,err:=DerivePinnedMacX64RunnerManifest(archive)
 if err!=nil || m.ListenerDigest()!=b.ListenerSHA || ctx.Err()!=nil{return deny}
 return verifyPublishedNativeRuntime(ctx,m,NativeSupervisorRuntimeRoot,NativeSupervisorEvidenceRoot,b.Stage,"cifleet",owner)
}

// No grants or chmod on existing ancestors. Strict empty ACL policy,
// canonical path, root ownership, no group/world write or special bits.
func verifyNativeRuntimeAncestors(ctx context.Context,root string,mode os.FileMode)bool{
 if !filepath.IsAbs(root) || filepath.Clean(root)!=root{return false}
 canonical,err:=filepath.EvalSymlinks(root)
 if err!=nil || canonical!=root{return false}
 for d:=root;;d=filepath.Dir(d){
  info,err:=os.Lstat(d)
  if err!=nil || !info.IsDir() || info.Mode()&(0022|os.ModeSetuid|os.ModeSetgid|os.ModeSticky)!=0{return false}
  st,ok:=info.Sys().(*syscall.Stat_t)
  if !ok || st.Uid!=0 || (d==root && info.Mode()!=os.ModeDir|mode){return false}
  if !inspectNativeRuntimeACL(ctx,d,"cifleet",""){return false}
  if d=="/"{return ctx.Err()==nil}
 }
}

// Fixture seam: caller must independently verify namespace/evidence
// ancestors. Exact ACL and manifest at observation time, not a TOCTOU
// fence against an already running process with the same UID.
func verifyPublishedNativeRuntime(ctx context.Context,m *RunnerTreeManifest,namespace,evidence,stage,account string,owner nativeRuntimeOwner)error{
 return verifyPublishedNativeRuntimeKind(ctx,m,namespace,evidence,stage,account,owner,false)
}
func verifyPublishedNativeRuntimeKind(ctx context.Context,m *RunnerTreeManifest,namespace,evidence,stage,account string,owner nativeRuntimeOwner,versionOnly bool)error{
 return verifyPublishedNativeRuntimePolicy(ctx,m,namespace,evidence,stage,account,owner,versionOnly,false)
}

// Post-version observation of the distinct unconfigured layout only.
// Never a fresh prelaunch candidate, launch approval, or containment proof.
// Caller establishes the fixed trusted ancestors; no reading log bodies,
// writes, ACL changes, release, retry or cleanup.
func verifyPublishedNativeVersionOnlyAfter(ctx context.Context,m *RunnerTreeManifest,namespace,evidence,stage,account string,owner nativeRuntimeOwner)error{
 return verifyPublishedNativeRuntimePolicy(ctx,m,namespace,evidence,stage,account,owner,true,true)
}
func verifyPublishedNativeRuntimePolicy(ctx context.Context,m *RunnerTreeManifest,namespace,evidence,stage,account string,owner nativeRuntimeOwner,versionOnly,postVersion bool)error{
 deny:=errors.New("published runtime candidate not verified")
 if (postVersion && !versionOnly) || ctx.Err()!=nil || os.Getuid()!=0 || os.Geteuid()!=0 ||
  !nativeRuntimeAccountMatches(account,owner) || !NativeStageNameValid(stage) ||
  !nativeRuntimeNamespaceClear(m) || filepath.Dir(namespace)!=filepath.Dir(evidence) ||
  filepath.Base(namespace)!="runtime" || filepath.Base(evidence)!="evidence"{return deny}
 // The version-only boundary additionally checks its fixed fixture base
 // and requires one reserved stage. The original JIT seam is unchanged.
 if versionOnly{
  base:=filepath.Dir(namespace)
  canonical,err:=filepath.EvalSymlinks(base)
  if err!=nil || canonical!=base{return deny}
  info,err:=os.Lstat(base)
  if err!=nil || info.Mode()!=os.ModeDir|0755{return deny}
  st,ok:=info.Sys().(*syscall.Stat_t)
  if !ok || st.Uid!=0 || !inspectNativeRuntimeACL(ctx,base,account,"") ||
   !nativeRuntimeSingleStage(namespace,stage){return deny}
 }
 for _,p:=range []string{namespace,evidence}{
  canonical,err:=filepath.EvalSymlinks(p)
  if err!=nil || canonical!=p{return deny}
  info,err:=os.Lstat(p)
  if err!=nil || !info.IsDir(){return deny}
  st,ok:=info.Sys().(*syscall.Stat_t)
  mode:=os.FileMode(0755);if p==evidence{mode=0700}
  if !ok || st.Uid!=0 || info.Mode()!=os.ModeDir|mode || !inspectNativeRuntimeACL(ctx,p,account,""){return deny}
 }
 slot:=filepath.Join(namespace,stage)
 root:=filepath.Join(slot,"job-runner")
 info,err:=os.Lstat(slot)
 if err!=nil || info.Mode()!=os.ModeDir|0700{return deny}
 st,ok:=info.Sys().(*syscall.Stat_t)
 if !ok || st.Uid!=0{return deny}
 entries,err:=os.ReadDir(slot)
 if err!=nil || len(entries)!=1 || entries[0].Name()!="job-runner" || !entries[0].IsDir(){return deny}
 if verifyNativeRuntimePublicationKind(ctx,evidence,stage,m.ListenerDigest(),owner,0,versionOnly)!=nil{return deny}
 for _,p:=range []string{filepath.Join(evidence,nativeRuntimePublicationSlot),filepath.Join(evidence,nativeRuntimePublicationSlot,"reservation.json")}{
  if !inspectNativeRuntimeACL(ctx,p,account,""){return deny}
 }
 if verifyRunnerTreeLayoutKind(ctx,m,root,0,true,&owner,postVersion,versionOnly)!=nil{return deny}
 for _,p:=range []string{slot,root}{
  if !inspectNativeRuntimeACL(ctx,p,account,nativeRuntimeListRights){return deny}
 }
 for _,name:=range nativeLayoutPlaceholders(versionOnly){
  rights:="delete";if nativeRuntimeDirectory(name){rights=""}
  if !inspectNativeRuntimeACL(ctx,filepath.Join(root,name),account,rights){return deny}
 }
 var diag *nativeDiagSnapshot
 if postVersion{
  // A bounded diagnostic exception permits only safe metadata. Check
  // the exact group and absence of ACLs on the enumerated log files,
  // without reading their contents or trusting their origin.
  diag,err=inspectNativePreparationDiag(ctx,filepath.Join(root,nativeDiagName),owner.uid)
  if err!=nil{return deny}
  for name,info:=range diag.files{
   st,ok:=info.Sys().(*syscall.Stat_t)
   if !ok || int(st.Gid)!=owner.gid ||
    !inspectNativeRuntimeACL(ctx,filepath.Join(root,nativeDiagName,name),account,""){return deny}
  }
 }
 if !inspectNativePayloadEmptyACL(ctx,m,root){return deny}
 if verifyRunnerTreeLayoutKind(ctx,m,root,0,true,&owner,postVersion,versionOnly)!=nil ||
  verifyNativeRuntimePublicationKind(ctx,evidence,stage,m.ListenerDigest(),owner,0,versionOnly)!=nil ||
  !nativeRuntimeAccountMatches(account,owner) || ctx.Err()!=nil{return deny}
 if postVersion{
  current,err:=inspectNativePreparationDiag(ctx,filepath.Join(root,nativeDiagName),owner.uid)
  if err!=nil || !sameNativeDiag(diag,current){return deny}
 }
 if versionOnly && !nativeRuntimeSingleStage(namespace,stage){return deny}
 return nil
}
