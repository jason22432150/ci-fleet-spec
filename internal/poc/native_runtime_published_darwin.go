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
 deny:=errors.New("published runtime candidate not verified")
 if ctx.Err()!=nil || os.Getuid()!=0 || os.Geteuid()!=0 ||
  !nativeRuntimeAccountMatches(account,owner) || !NativeStageNameValid(stage) ||
  !nativeRuntimeNamespaceClear(m) || filepath.Dir(namespace)!=filepath.Dir(evidence) ||
  filepath.Base(namespace)!="runtime" || filepath.Base(evidence)!="evidence"{return deny}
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
 if verifyRunnerTreeLayoutKind(ctx,m,root,0,true,&owner,false,versionOnly)!=nil{return deny}
 for _,p:=range []string{slot,root}{
  if !inspectNativeRuntimeACL(ctx,p,account,nativeRuntimeListRights){return deny}
 }
 for _,name:=range nativeLayoutPlaceholders(versionOnly){
  rights:="delete";if nativeRuntimeDirectory(name){rights=""}
  if !inspectNativeRuntimeACL(ctx,filepath.Join(root,name),account,rights){return deny}
 }
 if !inspectNativePayloadEmptyACL(ctx,m,root){return deny}
 if verifyRunnerTreeLayoutKind(ctx,m,root,0,true,&owner,false,versionOnly)!=nil ||
  verifyNativeRuntimePublicationKind(ctx,evidence,stage,m.ListenerDigest(),owner,0,versionOnly)!=nil ||
  !nativeRuntimeAccountMatches(account,owner) || ctx.Err()!=nil{return deny}
 return nil
}
