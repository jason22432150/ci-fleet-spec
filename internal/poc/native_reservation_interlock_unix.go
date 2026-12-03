//go:build darwin || linux

package poc

import (
 "context"
 "errors"
 "os"
 "path/filepath"
 "syscall"
)

// Advisory lock on the existing protected evidence directory inode.
// Both new reservation writers must cooperate. No lock file, permission
// change, wait loop or recovery operation. Closing the descriptor drops
// the lock; a successfully created durable reservation remains consumed.
// This is not a fence against old binaries, privileged replacement of
// ancestors, non-cooperating writers or running processes with the same UID.
func lockNativeReservationParent(ctx context.Context,parent string,uid int)(*os.File,error){
 deny:=errors.New("native reservation interlock denied")
 if ctx.Err()!=nil{return nil,deny}
 initial,ok:=nativeJITInitializationDirectory(parent,uid)
 if !ok{return nil,deny}
 fd,err:=syscall.Open(parent,syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
 if err!=nil{return nil,deny}
 f:=os.NewFile(uintptr(fd),parent)
 fail:=func()(*os.File,error){_ = f.Close();return nil,deny}
 valid:=func(i os.FileInfo)bool{
  if i==nil||i.Mode()!=os.ModeDir|0700{return false}
  st,ok:=i.Sys().(*syscall.Stat_t)
  return ok&&int(st.Uid)==uid
 }
 opened,err:=f.Stat()
 if err!=nil||!valid(opened)||!os.SameFile(initial,opened){return fail()}
 if syscall.Flock(fd,syscall.LOCK_EX|syscall.LOCK_NB)!=nil{return fail()}
 current,ok:=nativeJITInitializationDirectory(parent,uid)
 after,err:=f.Stat()
 if !ok||err!=nil||!valid(after)||!os.SameFile(opened,after)||!os.SameFile(after,current)||ctx.Err()!=nil{return fail()}
 return f,nil
}

// Absence only; partial, symbolic link, malformed and inaccessible
// initialization entries all deny legacy/version-only publication.
func nativeJITInitializationAbsentAt(parent string)bool{
 _,err:=os.Lstat(filepath.Join(parent,nativeJITInitializationSlot))
 return os.IsNotExist(err)
}
