//go:build darwin || linux

package poc

import (
 "context"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "syscall"
)

const nativeRuntimePublicationSlot="p00-runtime-publication"
const nativeRuntimePublicationProtocol="native-runtime-publication-v1"
const nativeVersionOnlyPublicationProtocol="native-version-only-publication-v1"

// Nonsecret one-shot reservation, not a launch approval or reusable lease.
func encodeNativeRuntimePublication(stage,digest string,owner nativeRuntimeOwner)([]byte,error){
 return encodeNativeRuntimePublicationKind(stage,digest,owner,false)
}
func encodeNativeRuntimePublicationKind(stage,digest string,owner nativeRuntimeOwner,versionOnly bool)([]byte,error){
 if !NativeStageNameValid(stage) || !nativeBindingDigest.MatchString(digest) ||
  !owner.valid() || owner.uid==0 || owner.gid==0 || owner.gid==80{
  return nil,errors.New("invalid native runtime publication identity")
 }
 protocol:=nativeRuntimePublicationProtocol
 if versionOnly{protocol=nativeVersionOnlyPublicationProtocol}
 return json.Marshal(struct{
  Protocol string `json:"protocol"`
  Stage string `json:"stage"`
  ListenerSHA string `json:"listener_sha256"`
  RunnerUID int `json:"runner_uid"`
  RunnerGID int `json:"runner_gid"`
 }{protocol,stage,digest,owner.uid,owner.gid})
}

// Private filesystem seam. The caller must verify the trusted ancestor,
// ACL and actual dedicated account before invoking it. Exclusive mkdir
// is the only admission operation, shared across stages and identities.
// The shared advisory directory lock serializes this admission with the
// initialization reservation. No release/recovery API: even an incomplete directory blocks all later
// reservations. This deliberately restricts P00 to a single publication
// until independent containment and operator recovery are designed.
func reserveNativeRuntimePublication(ctx context.Context,parent,stage,digest string,owner nativeRuntimeOwner,uid int)error{
 return reserveNativeRuntimePublicationKind(ctx,parent,stage,digest,owner,uid,false)
}
func reserveNativeRuntimePublicationKind(ctx context.Context,parent,stage,digest string,owner nativeRuntimeOwner,uid int,versionOnly bool)error{
 deny:=errors.New("native runtime publication denied; retain reservation")
 data,err:=encodeNativeRuntimePublicationKind(stage,digest,owner,versionOnly)
 if err!=nil || ctx.Err()!=nil || uid!=os.Geteuid() ||
  !filepath.IsAbs(parent) || filepath.Clean(parent)!=parent{return deny}
 lock,err:=lockNativeReservationParent(ctx,parent,uid)
 if err!=nil{return deny}
 defer lock.Close()
 if !nativeJITInitializationAbsentAt(parent){return deny}
 canonical,err:=filepath.EvalSymlinks(parent)
 if err!=nil || canonical!=parent{return deny}
 info,err:=os.Lstat(parent)
 if err!=nil || info.Mode()!=os.ModeDir|0700{return deny}
 st,ok:=info.Sys().(*syscall.Stat_t)
 if !ok || int(st.Uid)!=uid{return deny}
 slot:=filepath.Join(parent,nativeRuntimePublicationSlot)
 if os.Mkdir(slot,0700)!=nil{return deny}
 if os.Chmod(slot,0700)!=nil || syncSealedDir(parent)!=nil{return deny}
 if ctx.Err()!=nil{return deny}
 f,err:=os.OpenFile(filepath.Join(slot,"reservation.json"),os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
 if err!=nil{return deny}
 n,writeErr:=f.Write(data)
 if writeErr==nil && n!=len(data){writeErr=deny}
 if writeErr==nil{writeErr=f.Chmod(0600)}
 if writeErr==nil{writeErr=f.Sync()}
 closeErr:=f.Close()
 if writeErr!=nil || closeErr!=nil || syncSealedDir(slot)!=nil || syncSealedDir(parent)!=nil{return deny}
 after,err:=os.Lstat(parent)
 if err!=nil || !os.SameFile(info,after) || after.Mode()!=info.Mode() || !nativeJITInitializationAbsentAt(parent) || ctx.Err()!=nil{return deny}
 return nil
}
