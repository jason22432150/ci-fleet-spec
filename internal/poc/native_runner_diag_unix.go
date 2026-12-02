//go:build darwin || linux

package poc

import (
 "context"
 "errors"
 "io"
 "os"
 "path/filepath"
 "regexp"
 "syscall"
 "time"
)

// Runner 2.338.2 HostContext creates _diag and HostTraceListener uses
// {0}_{1:yyyyMMdd-HHmmss}-utc.log. Listener Program uses host type Runner.
// This is a bounded metadata-only exception for preparation logs, NOT
// authentication of their contents or origin. Never read log bodies.
const nativeDiagName="_diag"
const nativeDiagMaxFiles=16
const nativeDiagMaxBytes int64=64<<20
var nativeDiagLogName=regexp.MustCompile(`^Runner_[0-9]{8}-[0-9]{6}-utc\.log$`)

type nativeDiagSnapshot struct{
 dir os.FileInfo
 files map[string]os.FileInfo
}
func nativeDiagLogMetadata(info os.FileInfo,uid int)bool{
 if info==nil || !info.Mode().IsRegular() || info.Mode().Perm()&0133!=0 ||
  info.Mode().Perm()&0400==0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky)!=0 ||
  info.Size()<0 || info.Size()>nativeDiagMaxBytes{return false}
 st,ok:=info.Sys().(*syscall.Stat_t)
 return ok && int(st.Uid)==uid && st.Nlink==1
}
func nativeDiagDirectoryMetadata(info os.FileInfo,uid int)bool{
 return info!=nil && info.Mode()==os.ModeDir|0700 &&
  runnerTreeMetadata(info,uid,runnerTreeEntry{dir:true})
}
func inspectNativePreparationDiag(ctx context.Context,dir string,uid int)(*nativeDiagSnapshot,error){
 deny:=errors.New("unexpected or unsafe preparation _diag metadata")
 if ctx.Err()!=nil || uid<=0 || filepath.Base(dir)!=nativeDiagName{return nil,deny}
 before,err:=os.Lstat(dir)
 if err!=nil || !nativeDiagDirectoryMetadata(before,uid){return nil,deny}
 canonical,err:=filepath.EvalSymlinks(dir)
 if err!=nil || canonical!=dir{return nil,deny}
 fd,err:=syscall.Open(dir,syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
 if err!=nil{return nil,deny}
 f:=os.NewFile(uintptr(fd),dir);defer f.Close()
 opened,err:=f.Stat()
 if err!=nil || !nativeDiagDirectoryMetadata(opened,uid) || !sameTreeFile(before,opened){return nil,deny}
 names,err:=f.Readdirnames(nativeDiagMaxFiles+1)
 if (err!=nil && err!=io.EOF) || len(names)>nativeDiagMaxFiles{return nil,deny}
 snapshot:=&nativeDiagSnapshot{dir:before,files:make(map[string]os.FileInfo)}
 var total int64
 for _,name:=range names{
  if ctx.Err()!=nil || !nativeDiagLogName.MatchString(name){return nil,deny}
  if _,err:=time.Parse("20060102-150405",name[7:22]);err!=nil{return nil,deny}
  info,err:=os.Lstat(filepath.Join(dir,name))
  if err!=nil || !nativeDiagLogMetadata(info,uid){return nil,deny}
  if _,exists:=snapshot.files[name];exists{return nil,deny}
  total+=info.Size();if total>nativeDiagMaxBytes{return nil,deny}
  snapshot.files[name]=info
 }
 after,err:=f.Stat();current,pathErr:=os.Lstat(dir)
 if err!=nil || pathErr!=nil || !nativeDiagDirectoryMetadata(after,uid) ||
  !nativeDiagDirectoryMetadata(current,uid) || !sameTreeFile(opened,after) ||
  !sameTreeFile(opened,current) || ctx.Err()!=nil{return nil,deny}
 return snapshot,nil
}
func sameNativeDiag(a,b *nativeDiagSnapshot)bool{
 if a==nil || b==nil || !sameTreeFile(a.dir,b.dir) || len(a.files)!=len(b.files){return false}
 for name,info:=range a.files{if !sameTreeFile(info,b.files[name]){return false}}
 return true
}
