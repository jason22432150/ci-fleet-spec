//go:build darwin || linux

package poc

import (
 "context"
 "errors"
 "os"
 "path/filepath"
 "syscall"
)

// Candidate offline layout. Root/evidence ancestor stays private; the
// actual macOS ACL, hidden-file behavior, ancestor readability and
// effective access of the dedicated account remain separate gates.
var nativeRuntimePlaceholders = [...]string{".runner",".credentials",".credentials_rsaparams","_work","_diag"}
var nativeVersionOnlyPlaceholders = [...]string{"_work","_diag"}

// The default layout remains the existing JIT candidate. The version-only
// layout is internal, unconfigured, and never accepted by the JIT verifier.
func nativeLayoutPlaceholders(versionOnly bool)[]string{
 if versionOnly{return nativeVersionOnlyPlaceholders[:]}
 return nativeRuntimePlaceholders[:]
}
func nativeLayoutPlaceholder(name string,versionOnly bool)bool{
 for _,n:=range nativeLayoutPlaceholders(versionOnly){if n==name{return true}}
 return false
}

type nativeRuntimeOwner struct{uid,gid int}
func(o nativeRuntimeOwner)valid()bool{
 return o.uid>=0 && o.uid<=2147483647 && o.gid>=0 && o.gid<=2147483647
}
func nativeRuntimePlaceholder(name string)bool{
 for _,n:=range nativeRuntimePlaceholders{if n==name{return true}}
 return false
}
func nativeRuntimeDirectory(name string)bool{return name=="_work" || name=="_diag"}

func validNativeRuntimePlaceholder(path,name string,info os.FileInfo,owner nativeRuntimeOwner)bool{
 if info==nil || !nativeRuntimePlaceholder(name){return false}
 st,ok:=info.Sys().(*syscall.Stat_t)
 if !ok || int(st.Uid)!=owner.uid || int(st.Gid)!=owner.gid{return false}
 if nativeRuntimeDirectory(name){
  if info.Mode()!=os.ModeDir|0700{return false}
  entries,err:=os.ReadDir(path)
  return err==nil && len(entries)==0
 }
 return info.Mode()==0600 && st.Nlink==1 && info.Size()==0
}

// Only called after the fresh sealed tree passed complete verification.
// On failure keep the partial candidate, never repair/reuse/remove it.
// No user-provided file names, credential data, or shell commands.
func createNativeRuntimePlaceholders(ctx context.Context,root string,owner nativeRuntimeOwner)error{
 return createNativeLayoutPlaceholders(ctx,root,owner,false)
}

func createNativeLayoutPlaceholders(ctx context.Context,root string,owner nativeRuntimeOwner,versionOnly bool)error{
 deny:=errors.New("private runtime candidate incomplete; retain evidence")
 if ctx.Err()!=nil || !owner.valid(){return deny}
 if err:=os.Chmod(root,0700);err!=nil{return deny}
 for _,name:=range nativeLayoutPlaceholders(versionOnly){
  if ctx.Err()!=nil{return deny}
  p:=filepath.Join(root,name)
  if nativeRuntimeDirectory(name){
   if os.Mkdir(p,0700)!=nil || os.Chown(p,owner.uid,owner.gid)!=nil ||
    os.Chmod(p,0700)!=nil || syncSealedDir(p)!=nil{return deny}
  }else{
   f,err:=os.OpenFile(p,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
   if err!=nil{return deny}
   err=f.Chown(owner.uid,owner.gid)
   if err==nil{err=f.Chmod(0600)}
   if err==nil{err=f.Sync()}
   closeErr:=f.Close()
   if err!=nil || closeErr!=nil{return deny}
  }
 }
 if syncSealedDir(root)!=nil || ctx.Err()!=nil{return deny}
 return nil
}
