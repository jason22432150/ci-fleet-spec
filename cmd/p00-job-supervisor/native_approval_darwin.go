//go:build darwin

package main

import (
 "bytes"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"
 "syscall"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

const approvalLimit=1024

func approvalFile(info os.FileInfo,uid uint32)bool{
 if info==nil || info.Mode()!=0600 || !isolationOwner(info,uid) ||
  info.Size()<=0 || info.Size()>approvalLimit{return false}
 st,ok:=info.Sys().(*syscall.Stat_t)
 return ok && st.Nlink==1
}

// The fixed private parent is provisioned by the operator. The nonroot
// temporary directory variant is used only by tests. No secrets in approval.
func readNativeLaunchApproval(parent string,b poc.NativeJobBinding)(poc.NativeLaunchApproval,error){
 deny:=errors.New("native launch approval missing or invalid")
 var a poc.NativeLaunchApproval
 if !b.Valid() || !privateDir(parent){return a,deny}
 path:=filepath.Join(parent,b.Stage+".approval.json")
 initial,err:=os.Lstat(path)
 uid:=uint32(os.Geteuid())
 if err!=nil || !approvalFile(initial,uid){return a,deny}
 fd,err:=syscall.Open(path,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
 if err!=nil{return a,deny}
 f:=os.NewFile(uintptr(fd),path);defer f.Close()
 before,err:=f.Stat()
 if err!=nil || !approvalFile(before,uid) || !sameIsolatedFile(initial,before){return a,deny}
 raw,err:=io.ReadAll(io.LimitReader(f,approvalLimit+1))
 if err!=nil || int64(len(raw))!=before.Size() || len(raw)>approvalLimit ||
  json.Unmarshal(raw,&a)!=nil{return poc.NativeLaunchApproval{},deny}
 // Require the exact fixed JSON representation written by the operator
 // tool (canonical Go JSON plus LF); reject duplicates/unknown fields.
 canonical,err:=json.Marshal(a)
 if err!=nil || !bytes.Equal(raw,append(canonical,'\n')){return poc.NativeLaunchApproval{},deny}
 after,err:=f.Stat();current,pathErr:=os.Lstat(path)
 if err!=nil || pathErr!=nil || !approvalFile(after,uid) || !approvalFile(current,uid) ||
  !sameIsolatedFile(before,after) || !sameIsolatedFile(before,current) || !privateDir(parent){
  return poc.NativeLaunchApproval{},deny
 }
 return a,nil
}

// Reserve an exclusive evidence directory BEFORE launch. It is the
// durable one-shot consumption fence, never removed or reused on failure.
// A valid receipt does not prove a remote job is safe or authorize ACK.
// Trusted caller must check the real root host and independently hash
// the installed supervisor. Tests only supply synthetic metadata.
func reserveApprovedNativeLaunch(parent string,b poc.NativeJobBinding,digest string,i isolatedRunnerIdentity,now time.Time)(string,error){
 deny:=errors.New("native launch approval denied or already consumed; retain evidence")
 a,err:=readNativeLaunchApproval(parent,b)
 if err!=nil || !a.Matches(b,digest,i.uid,i.gid,now){return "",deny}
 dir:=filepath.Join(parent,b.Stage)
 if os.Mkdir(dir,0700)!=nil || syncDir(parent)!=nil{return "",deny}
 if persist(dir,"native-approval-consumed.json",a)!=nil{return "",deny}
 return dir,nil
}

// Re-hash the installed executable, never a runner-owned path. This
// checks the operator's expected binary pin, not a code-signing identity.
// The protected installation must remain stable; ACL/TOCTOU guarantees
// beyond these POSIX checks are not established here.
func isolatedSupervisorDigest(exe string)(string,error){
 deny:=errors.New("installed supervisor hash unavailable")
 if !isolatedSupervisorHost(exe){return "",deny}
 initial,err:=os.Lstat(exe)
 if err!=nil || initial.Size()<=0 || initial.Size()>64<<20{return "",deny}
 fd,err:=syscall.Open(exe,syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,0)
 if err!=nil{return "",deny}
 f:=os.NewFile(uintptr(fd),exe);defer f.Close()
 before,err:=f.Stat()
 if err!=nil || !sameIsolatedFile(initial,before) || before.Mode()!=0755 || !isolationOwner(before,0){return "",deny}
 hash:=sha256.New()
 n,err:=io.Copy(hash,io.LimitReader(f,(64<<20)+1))
 if err!=nil || n!=before.Size() || n>64<<20{return "",deny}
 after,err:=f.Stat();current,pathErr:=os.Lstat(exe)
 if err!=nil || pathErr!=nil || !sameIsolatedFile(before,after) ||
  !sameIsolatedFile(before,current) || !isolatedSupervisorHost(exe){return "",deny}
 return hex.EncodeToString(hash.Sum(nil)),nil
}
