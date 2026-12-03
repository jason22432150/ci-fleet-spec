//go:build darwin

package poc

import (
 "context"
 "errors"
 "os"
 "os/user"
 "path/filepath"
 "runtime"
 "strconv"
 "syscall"
)

// Exact metadata for the separately installed diagnostic. The test seam
// uses only owned disposable fixture files; never executes them.
func nativeRuntimeDiagnosticMetadata(path string,uid int)bool{
 if !filepath.IsAbs(path) || filepath.Clean(path)!=path || uid!=os.Geteuid(){return false}
 canonical,err:=filepath.EvalSymlinks(path)
 if err!=nil || canonical!=path{return false}
 for _,p:=range []string{filepath.Dir(path),path}{
  info,err:=os.Lstat(p)
  if err!=nil{return false}
  st,ok:=info.Sys().(*syscall.Stat_t)
  if !ok || int(st.Uid)!=uid{return false}
  if p==path{
   if info.Mode()!=0700 || st.Nlink!=1 || info.Size()<=0 || info.Size()>64<<20{return false}
  }else if info.Mode()!=os.ModeDir|0700{return false}
 }
 return true
}

// Separate diagnostic authority, never accepted by any launch, approval,
// isolation-child or ACL publication API. Operator must independently
// verify the built executable and install it without replacement.
// Do not change system ACLs to satisfy strict checks.
func ObserveNativeRuntimeDiagnostic(ctx context.Context)(NativeRuntimeHostObservation,error){
 deny:=errors.New("standalone runtime diagnostic unavailable")
 if runtime.GOARCH!="amd64" || os.Getuid()!=0 || os.Geteuid()!=0 || ctx.Err()!=nil{return NativeRuntimeHostObservation{},deny}
 exe,err:=os.Executable()
 if err!=nil || exe!=NativeRuntimeDiagnosticPath ||
  !nativeRuntimeDiagnosticMetadata(exe,0) ||
  !verifyNativeRuntimeAncestors(ctx,filepath.Dir(exe),0700) ||
  !inspectNativeRuntimeACL(ctx,exe,"cifleet",""){return NativeRuntimeHostObservation{},deny}
 u,err:=user.Lookup("cifleet")
 if err!=nil{return NativeRuntimeHostObservation{},deny}
 uid,e1:=strconv.ParseUint(u.Uid,10,31)
 gid,e2:=strconv.ParseUint(u.Gid,10,31)
 if e1!=nil || e2!=nil{return NativeRuntimeHostObservation{},deny}
 owner:=nativeRuntimeOwner{int(uid),int(gid)}
 if !nativeRuntimeAccountMatches("cifleet",owner){return NativeRuntimeHostObservation{},deny}
 return observeNativeRuntimeHost(ctx,owner)
}
