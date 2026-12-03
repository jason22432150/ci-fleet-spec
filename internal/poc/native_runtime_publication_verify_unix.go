//go:build darwin || linux

package poc

import (
 "bytes"
 "context"
 "errors"
 "io"
 "os"
 "path/filepath"
 "syscall"
)

// Read the exact canonical reservation, without following a link or
// accepting a partial record. Caller verifies the protected ancestors
// and their ACL separately. This is observation, never release/cleanup.
func verifyNativeRuntimePublication(ctx context.Context,parent,stage,digest string,owner nativeRuntimeOwner,uid int)error{
 return verifyNativeRuntimePublicationKind(ctx,parent,stage,digest,owner,uid,false)
}
func verifyNativeRuntimePublicationKind(ctx context.Context,parent,stage,digest string,owner nativeRuntimeOwner,uid int,versionOnly bool)error{
 deny:=errors.New("native runtime publication not verified")
 want,err:=encodeNativeRuntimePublicationKind(stage,digest,owner,versionOnly)
 if err!=nil || ctx.Err()!=nil || uid!=os.Geteuid() ||
  !filepath.IsAbs(parent) || filepath.Clean(parent)!=parent{return deny}
 canonical,err:=filepath.EvalSymlinks(parent)
 if err!=nil || canonical!=parent || !nativeJITInitializationAbsentAt(parent){return deny}
 slot:=filepath.Join(parent,nativeRuntimePublicationSlot)
 var dirs []os.FileInfo
 for _,p:=range []string{parent,slot}{
  info,err:=os.Lstat(p)
  if err!=nil || info.Mode()!=os.ModeDir|0700{return deny}
  st,ok:=info.Sys().(*syscall.Stat_t)
  if !ok || int(st.Uid)!=uid{return deny}
  dirs=append(dirs,info)
 }
 path:=filepath.Join(slot,"reservation.json")
 valid:=func(info os.FileInfo)bool{
  if info==nil || info.Mode()!=0600 || info.Size()!=int64(len(want)){return false}
  st,ok:=info.Sys().(*syscall.Stat_t)
  return ok && int(st.Uid)==uid && st.Nlink==1
 }
 initial,err:=os.Lstat(path)
 if err!=nil || !valid(initial){return deny}
 fd,err:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
 if err!=nil{return deny}
 f:=os.NewFile(uintptr(fd),path);defer f.Close()
 before,err:=f.Stat()
 if err!=nil || !valid(before) || !sameTreeFile(initial,before){return deny}
 data,err:=io.ReadAll(io.LimitReader(f,int64(len(want))+1))
 if err!=nil || !bytes.Equal(data,want){return deny}
 after,err:=f.Stat();current,pathErr:=os.Lstat(path)
 if err!=nil || pathErr!=nil || !valid(after) || !valid(current) ||
  !sameTreeFile(before,after) || !sameTreeFile(before,current){return deny}
 entries,err:=os.ReadDir(slot)
 if err!=nil || len(entries)!=1 || entries[0].Name()!="reservation.json"{return deny}
 for i,p:=range []string{parent,slot}{
  info,err:=os.Lstat(p)
  if err!=nil || !sameTreeFile(dirs[i],info){return deny}
 }
 if ctx.Err()!=nil || !nativeJITInitializationAbsentAt(parent){return deny}
 return nil
}
