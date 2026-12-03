//go:build darwin || linux

package poc

import (
 "context"
 "errors"
 "io"
 "os"
 "path/filepath"
 "syscall"
)

// Private namespace reservation. The caller must separately verify the
// fixed operator-provisioned ancestor and its ACL before using this seam.
// The per-stage slot remains 0700 and is never reused or automatically
// removed, even when archive validation or materialization fails.
// No ACL grant, real JIT or process launch.
func reserveNativeRuntimeNamespace(ctx context.Context,parent,stage string,archive io.Reader,p RunnerPackage,uid int,owner nativeRuntimeOwner)(NativeSealedPayload,error){
 return reserveNativeRuntimeNamespaceKind(ctx,parent,stage,archive,p,uid,owner,false)
}
func reserveNativeVersionOnlyNamespace(ctx context.Context,parent,stage string,archive io.Reader,p RunnerPackage,uid int,owner nativeRuntimeOwner)(NativeSealedPayload,error){
 return reserveNativeRuntimeNamespaceKind(ctx,parent,stage,archive,p,uid,owner,true)
}
func reserveNativeRuntimeNamespaceKind(ctx context.Context,parent,stage string,archive io.Reader,p RunnerPackage,uid int,owner nativeRuntimeOwner,versionOnly bool)(NativeSealedPayload,error){
 deny:=errors.New("private runtime namespace not prepared; retain reservation")
 if ctx.Err()!=nil || archive==nil || !NativeStageNameValid(stage) ||
  !owner.valid() || uid!=os.Geteuid() ||
  !filepath.IsAbs(parent) || filepath.Clean(parent)!=parent{return NativeSealedPayload{},deny}
 canonical,err:=filepath.EvalSymlinks(parent)
 if err!=nil || canonical!=parent{return NativeSealedPayload{},deny}
 before,err:=os.Lstat(parent)
 if err!=nil || before.Mode()!=os.ModeDir|0755{return NativeSealedPayload{},deny}
 st,ok:=before.Sys().(*syscall.Stat_t)
 if !ok || int(st.Uid)!=uid{return NativeSealedPayload{},deny}
 slot:=filepath.Join(parent,stage)
 if os.Mkdir(slot,0700)!=nil || os.Chmod(slot,0700)!=nil || syncSealedDir(parent)!=nil{return NativeSealedPayload{},deny}
 got,err:=materializeSealedRunnerLayoutKind(ctx,slot,"job-runner",archive,p,uid,&owner,versionOnly)
 if err!=nil{return NativeSealedPayload{},deny}
 after,err:=os.Lstat(parent)
 if err!=nil || !os.SameFile(before,after) || after.Mode()!=before.Mode(){return NativeSealedPayload{},deny}
 entries,err:=os.ReadDir(slot)
 if err!=nil || len(entries)!=1 || entries[0].Name()!="job-runner" || !entries[0].IsDir(){return NativeSealedPayload{},deny}
 if syncSealedDir(slot)!=nil || syncSealedDir(parent)!=nil || ctx.Err()!=nil{return NativeSealedPayload{},deny}
 return got,nil
}
