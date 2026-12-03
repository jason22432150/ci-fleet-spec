//go:build darwin || linux

package poc

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"
 "syscall"
)

const nativeJITInitializationSlot="p00-jit-initialization"
const nativeJITInitializationProtocol="native-jit-initialization-intent-v1"

type nativeJITInitializationState string
const (
 nativeJITInitializationUnverified nativeJITInitializationState="retained_or_unverified"
 nativeJITInitializationAbsent nativeJITInitializationState="absent_observed"
 nativeJITInitializationReserved nativeJITInitializationState="intent_recorded"
)

// Nonsecret exact identity only. No credential bytes, credential digest,
// endpoint, approval token or assertion that initialization succeeded.
func encodeNativeJITInitialization(b NativeJobBinding,owner nativeRuntimeOwner)([]byte,error){
 if !b.Valid()||!owner.valid()||owner.uid==0||owner.gid==0||owner.gid==80{
  return nil,errors.New("invalid native JIT initialization identity")
 }
 return json.Marshal(struct{
  Protocol string `json:"protocol"`
  Binding NativeJobBinding `json:"binding"`
  RunnerUID int `json:"runner_uid"`
  RunnerGID int `json:"runner_gid"`
 }{nativeJITInitializationProtocol,b,owner.uid,owner.gid})
}

// Internal offline filesystem seam; callers must establish protected
// ancestor/ACL and exclusive orchestration authority separately. No
// production caller. Do not infer containment or permission from POSIX.
func nativeJITInitializationDirectory(p string,uid int)(os.FileInfo,bool){
 if uid!=os.Geteuid()||!filepath.IsAbs(p)||filepath.Clean(p)!=p{return nil,false}
 canonical,err:=filepath.EvalSymlinks(p)
 if err!=nil||canonical!=p{return nil,false}
 info,err:=os.Lstat(p)
 if err!=nil||info.Mode()!=os.ModeDir|0700{return nil,false}
 st,ok:=info.Sys().(*syscall.Stat_t)
 return info,ok&&int(st.Uid)==uid
}

func nativeJITInitializationUnpublished(parent string)bool{
 _,err:=os.Lstat(filepath.Join(parent,nativeRuntimePublicationSlot))
 return os.IsNotExist(err)
}

// Any existing slot is a consumed attempt, even if its record is absent
// or incomplete. A matching record is only an observation, never a
// resumable lease. This function does not repair, release or authorize.
func observeNativeJITInitialization(ctx context.Context,parent string,b NativeJobBinding,owner nativeRuntimeOwner,uid int)nativeJITInitializationState{
 want,err:=encodeNativeJITInitialization(b,owner)
 if err!=nil||ctx.Err()!=nil{return nativeJITInitializationUnverified}
 initial,ok:=nativeJITInitializationDirectory(parent,uid)
 if !ok||!nativeJITInitializationUnpublished(parent){return nativeJITInitializationUnverified}
 slot:=filepath.Join(parent,nativeJITInitializationSlot)
 if _,err:=os.Lstat(slot);os.IsNotExist(err){
  after,ok:=nativeJITInitializationDirectory(parent,uid)
  if ok&&sameTreeFile(initial,after)&&nativeJITInitializationUnpublished(parent)&&ctx.Err()==nil{
   return nativeJITInitializationAbsent
  }
  return nativeJITInitializationUnverified
 }
 slotInfo,ok:=nativeJITInitializationDirectory(slot,uid)
 if !ok{return nativeJITInitializationUnverified}
 path:=filepath.Join(slot,"intent.json")
 valid:=func(i os.FileInfo)bool{
  if i==nil||i.Mode()!=0600||i.Size()!=int64(len(want)){return false}
  st,ok:=i.Sys().(*syscall.Stat_t)
  return ok&&int(st.Uid)==uid&&st.Nlink==1
 }
 before,err:=os.Lstat(path)
 if err!=nil||!valid(before){return nativeJITInitializationUnverified}
 fd,err:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
 if err!=nil{return nativeJITInitializationUnverified}
 f:=os.NewFile(uintptr(fd),path);defer f.Close()
 opened,err:=f.Stat()
 if err!=nil||!valid(opened)||!sameTreeFile(before,opened){return nativeJITInitializationUnverified}
 data,err:=io.ReadAll(io.LimitReader(f,int64(len(want))+1))
 if err!=nil||!bytes.Equal(data,want){return nativeJITInitializationUnverified}
 current,err:=f.Stat();onDisk,pathErr:=os.Lstat(path)
 if err!=nil||pathErr!=nil||!valid(current)||!valid(onDisk)||
  !sameTreeFile(opened,current)||!sameTreeFile(opened,onDisk){return nativeJITInitializationUnverified}
 entries,err:=os.ReadDir(slot)
 if err!=nil||len(entries)!=1||entries[0].Name()!="intent.json"{return nativeJITInitializationUnverified}
 for _,d:=range []struct{path string;before os.FileInfo}{{parent,initial},{slot,slotInfo}}{
  after,ok:=nativeJITInitializationDirectory(d.path,uid)
  if !ok||!sameTreeFile(d.before,after){return nativeJITInitializationUnverified}
 }
 if ctx.Err()!=nil||!nativeJITInitializationUnpublished(parent){return nativeJITInitializationUnverified}
 return nativeJITInitializationReserved
}

// Exclusive mkdir is the one-shot admission point. No file payload is
// accepted by this API. A failure after mkdir retains the attempt.
// Both reservation writers use the same nonblocking directory lock.
// The durable slot, not the lock, prevents reuse after return or crash.
// No initialized publication route or production initializer is enabled.
func reserveNativeJITInitialization(ctx context.Context,parent string,b NativeJobBinding,owner nativeRuntimeOwner,uid int)error{
 deny:=errors.New("native JIT initialization denied; retain reservation")
 data,err:=encodeNativeJITInitialization(b,owner)
 if err!=nil||ctx.Err()!=nil{return deny}
 lock,err:=lockNativeReservationParent(ctx,parent,uid)
 if err!=nil{return deny}
 defer lock.Close()
 before,ok:=nativeJITInitializationDirectory(parent,uid)
 if !ok||!nativeJITInitializationUnpublished(parent){return deny}
 slot:=filepath.Join(parent,nativeJITInitializationSlot)
 if os.Mkdir(slot,0700)!=nil{return deny}
 if os.Chmod(slot,0700)!=nil||syncSealedDir(parent)!=nil||ctx.Err()!=nil||
  !nativeJITInitializationUnpublished(parent){return deny}
 f,err:=os.OpenFile(filepath.Join(slot,"intent.json"),os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
 if err!=nil{return deny}
 n,writeErr:=f.Write(data)
 if writeErr==nil&&n!=len(data){writeErr=deny}
 if writeErr==nil{writeErr=f.Chmod(0600)}
 if writeErr==nil{writeErr=f.Sync()}
 closeErr:=f.Close()
 if writeErr!=nil||closeErr!=nil||syncSealedDir(slot)!=nil||syncSealedDir(parent)!=nil{return deny}
 after,ok:=nativeJITInitializationDirectory(parent,uid)
 if !ok||!os.SameFile(before,after)||ctx.Err()!=nil||
  observeNativeJITInitialization(ctx,parent,b,owner,uid)!=nativeJITInitializationReserved{return deny}
 return nil
}
