//go:build darwin || linux

package sdk

import (
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "io"
 "os"
 "os/user"
 "path/filepath"
 "runtime"
 "strconv"
 "syscall"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

const trustedNativeSupervisorPath=poc.NativeSupervisorInstallPath
const nativeRunnerHome=poc.NativeRunnerHome
const nativeSupervisorMax int64=64<<20

// Offline command contract only. No exec.Cmd, sudo, privilege transition,
// installation or live CLI is provided here. A future privileged launcher
// must establish the installation pin independently, use an isolated
// supervisor identity, and implement the fixed binding protocol.
type nativeSupervisorCommandPlan struct{
 executable string
 args []string
 directory string
 env []string
 runnerUID,runnerGID uint32
 supervisorDigest string
 binding poc.NativeJobBinding
}

// The Runner UID is a target identity, NOT the Supervisor UID. The
// stage argument refers only to the legacy preparation evidence; the
// canonical command wire selects the separate protected runtime slot.
// Never treat a same-UID supervisor as a trusted isolation boundary.
func planNativeSupervisorCommand(b poc.NativeJobBinding,stage string,u *user.User,digest string)(nativeSupervisorCommandPlan,error){
 deny:=errors.New("native supervisor command plan denied")
 if !b.Valid() || stage!=filepath.Join(nativeRunnerHome,b.Stage) ||
  u==nil || u.Username!="cifleet" || u.HomeDir!=nativeRunnerHome{return nativeSupervisorCommandPlan{},deny}
 uid,uidErr:=strconv.ParseUint(u.Uid,10,32)
 gid,gidErr:=strconv.ParseUint(u.Gid,10,32)
 if uidErr!=nil || gidErr!=nil || uid==0 || gid==0 || gid==80 || uid>=1<<31 || gid>=1<<31 ||
  strconv.FormatUint(uid,10)!=u.Uid || strconv.FormatUint(gid,10)!=u.Gid || !validSupervisorDigest(digest){return nativeSupervisorCommandPlan{},deny}
 args,err:=poc.NativeSupervisorLaunchArgs(b)
 if err!=nil{return nativeSupervisorCommandPlan{},deny}
 return nativeSupervisorCommandPlan{
  executable:trustedNativeSupervisorPath,
  args:append([]string{trustedNativeSupervisorPath},args...),
  directory:"/",
  env:[]string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"},
  runnerUID:uint32(uid),runnerGID:uint32(gid),supervisorDigest:digest,binding:b,
 },nil
}

func validSupervisorDigest(digest string)bool{
 raw,err:=hex.DecodeString(digest)
 return err==nil && len(raw)==sha256.Size && hex.EncodeToString(raw)==digest
}

// Root-owned, non-group/world-writable canonical ancestors. No symlink
// components. POSIX metadata checks do not prove ACL isolation or pin an
// open executable handle across Start; these remain launcher obligations.
func trustedSupervisorAncestors(path string)bool{
 if !filepath.IsAbs(path) || filepath.Clean(path)!=path{return false}
 for dir:=filepath.Dir(path);;dir=filepath.Dir(dir){
  info,err:=os.Lstat(dir)
  if err!=nil || !info.IsDir() || !stageOwner(info,0) || info.Mode().Perm()&0022!=0{return false}
  if dir=="/"{return true}
 }
}
func validSupervisorFile(info os.FileInfo,uid int)bool{
 if info==nil || info.Mode()!=0755 || !stageOwner(info,uid) || info.Size()<=0 || info.Size()>nativeSupervisorMax{return false}
 st,ok:=info.Sys().(*syscall.Stat_t)
 return ok && st.Nlink==1
}

// Separate file verifier for synthetic fixtures. Production always supplies
// the fixed installation path and root ownership, not a runner-owned copy.
func verifySupervisorBinary(path,digest string,uid int)error{
 deny:=errors.New("native supervisor executable not verified")
 if !validSupervisorDigest(digest) || !filepath.IsAbs(path) || filepath.Clean(path)!=path{return deny}
 canonical,err:=filepath.EvalSymlinks(path)
 if err!=nil || canonical!=path{return deny}
 initial,err:=os.Lstat(path)
 if err!=nil || !validSupervisorFile(initial,uid){return deny}
 fd,err:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
 if err!=nil{return deny}
 f:=os.NewFile(uintptr(fd),path);defer f.Close()
 before,err:=f.Stat()
 if err!=nil || !validSupervisorFile(before,uid) || !sameNativeListenerFile(initial,before){return deny}
 hash:=sha256.New()
 n,err:=io.Copy(hash,io.LimitReader(f,nativeSupervisorMax+1))
 if err!=nil || n!=before.Size() || n>nativeSupervisorMax || hex.EncodeToString(hash.Sum(nil))!=digest{return deny}
 after,err:=f.Stat()
 current,pathErr:=os.Lstat(path)
 if err!=nil || pathErr!=nil || !validSupervisorFile(after,uid) || !validSupervisorFile(current,uid) ||
  !sameNativeListenerFile(before,after) || !sameNativeListenerFile(before,current){return deny}
 return nil
}

// Read-only production planning entry point. The expected SHA must be
// supplied by a trusted controller installation manifest; never derive it
// from the file being checked. The plan deliberately cannot launch anything.
func buildPinnedNativeSupervisorPlan(b poc.NativeJobBinding,stage string,uid int,digest string)(nativeSupervisorCommandPlan,error){
 deny:=errors.New("native supervisor installation not verified")
 if runtime.GOOS!="darwin" || runtime.GOARCH!="amd64"{return nativeSupervisorCommandPlan{},deny}
 u,err:=user.Lookup("cifleet")
 if err!=nil{return nativeSupervisorCommandPlan{},deny}
 plan,err:=planNativeSupervisorCommand(b,stage,u,digest)
 if err!=nil || uid<=0 || uint32(uid)!=plan.runnerUID{return nativeSupervisorCommandPlan{},deny}
 if _,err:=stageInfo(stage,uid);err!=nil{return nativeSupervisorCommandPlan{},deny}
 if !trustedSupervisorAncestors(plan.executable) || verifySupervisorBinary(plan.executable,digest,0)!=nil ||
  !trustedSupervisorAncestors(plan.executable){return nativeSupervisorCommandPlan{},deny}
 return plan,nil
}
