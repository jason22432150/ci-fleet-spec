//go:build darwin || linux

package sdk

import (
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "io"
 "os"
 "path/filepath"
 "syscall"
)

const nativeListenerLimit int64 = 64<<20

// Keep directory and file identities from binding to handoff. A byte-identical
// replacement at a different inode is not the selected executable.
// These are observations, not open executable handles or a launch-time fence.
type nativeListenerIdentity struct {
 runner,bin,file os.FileInfo
}

func nativeListenerDir(path string,uid int,private bool)(os.FileInfo,error){
 deny:=errors.New("native listener directory invalid")
 canonical,err:=filepath.EvalSymlinks(path)
 if err!=nil || canonical!=path{return nil,deny}
 info,err:=os.Lstat(path)
 if err!=nil || !info.IsDir() || !stageOwner(info,uid) ||
  info.Mode()&0022!=0 || info.Mode().Perm()&0500!=0500 ||
  (private && info.Mode()!=os.ModeDir|0700){return nil,deny}
 return info,nil
}
func nativeListenerFile(info os.FileInfo,uid int)bool{
 if info==nil || info.Mode()!=0700 || !stageOwner(info,uid) ||
  info.Size()<=0 || info.Size()>nativeListenerLimit{return false}
 st,ok:=info.Sys().(*syscall.Stat_t)
 return ok && st.Nlink==1
}
func sameNativeListenerFile(a,b os.FileInfo)bool{
 return a!=nil && b!=nil && os.SameFile(a,b) &&
  a.Size()==b.Size() && a.ModTime().Equal(b.ModTime()) && a.Mode()==b.Mode()
}

// Independently hash the actual staged Listener, not just the preparation
// JSON. The expected digest still has to be obtained by the trusted
// controller independently of runner-owned files. No executable is run.
// O_NOFOLLOW and O_NONBLOCK protect the final component; ancestor paths
// are checked before/after but not opened with descriptor-relative traversal.
func(s *boundNativeStage)inspectListener()(*nativeListenerIdentity,error){
 deny:=errors.New("native listener integrity not verified")
 if !s.same(){return nil,deny}
 runnerPath:=filepath.Join(s.path,"job-runner")
 binPath:=filepath.Join(runnerPath,"bin")
 path:=filepath.Join(binPath,"Runner.Listener")
 runner,err:=nativeListenerDir(runnerPath,s.uid,true)
 if err!=nil{return nil,deny}
 bin,err:=nativeListenerDir(binPath,s.uid,false)
 if err!=nil{return nil,deny}
 initial,err:=os.Lstat(path)
 if err!=nil || !nativeListenerFile(initial,s.uid){return nil,deny}
 fd,err:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
 if err!=nil{return nil,deny}
 f:=os.NewFile(uintptr(fd),path);defer f.Close()
 before,err:=f.Stat()
 if err!=nil || !nativeListenerFile(before,s.uid) || !sameNativeListenerFile(initial,before){return nil,deny}
 h:=sha256.New()
 n,err:=io.Copy(h,io.LimitReader(f,nativeListenerLimit+1))
 if err!=nil || n!=before.Size() || n>nativeListenerLimit ||
  hex.EncodeToString(h.Sum(nil))!=s.binding.ListenerSHA{return nil,deny}
 after,err:=f.Stat()
 current,pathErr:=os.Lstat(path)
 runnerAfter,runnerErr:=nativeListenerDir(runnerPath,s.uid,true)
 binAfter,binErr:=nativeListenerDir(binPath,s.uid,false)
 if err!=nil || pathErr!=nil || runnerErr!=nil || binErr!=nil ||
  !nativeListenerFile(after,s.uid) || !nativeListenerFile(current,s.uid) ||
  !sameNativeListenerFile(before,after) || !sameNativeListenerFile(before,current) ||
  !os.SameFile(runner,runnerAfter) || !os.SameFile(bin,binAfter) || !s.same(){return nil,deny}
 return &nativeListenerIdentity{runner:runner,bin:bin,file:before},nil
}
func(s *boundNativeStage)verifyListener()bool{
 if s==nil || s.listener==nil{return false}
 current,err:=s.inspectListener()
 return err==nil && os.SameFile(s.listener.runner,current.runner) &&
  os.SameFile(s.listener.bin,current.bin) && sameNativeListenerFile(s.listener.file,current.file)
}
