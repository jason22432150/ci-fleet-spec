//go:build darwin || linux

package sdk

import (
 "context"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "runtime"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// Publish only into the fixed root-owned evidence directory. This is an
// internal adapter, not an operator approval UI or an authorization source.
// The caller must obtain explicit approval independently; no live CLI.
func publishNativeLaunchApproval(ctx context.Context,j *jobJournal,p *nativeAdmissionPermit,a poc.NativeLaunchApproval)error{
 deny:=errors.New("protected native approval publication denied")
 if j==nil || p==nil || runtime.GOOS!="darwin" || runtime.GOARCH!="amd64" ||
  os.Getuid()!=0 || os.Geteuid()!=0 || ctx.Err()!=nil{return deny}
 j.mu.Lock();defer j.mu.Unlock()
 n:=j.record
 root:=poc.NativeSupervisorEvidenceRoot
 if j.failed || p!=j.admissionPermit || p.journal!=j || n.Phase!="jit_verified" ||
  n.NativeBinding==nil || j.credential==nil || !j.nativeStageReadyLocked() ||
  filepath.Dir(j.dir)!=root || !privateJournalDir(j.dir) ||
  !trustedSupervisorAncestors(filepath.Join(root,"approval")) ||
  !a.Matches(*n.NativeBinding,p.approval.SupervisorSHA,p.approval.RunnerUID,p.approval.RunnerGID,time.Now()) ||
  verifySupervisorBinary(trustedNativeSupervisorPath,p.approval.SupervisorSHA,0)!=nil ||
  ctx.Err()!=nil{return deny}
 return writeNativeApprovalExclusive(root,a,time.Now())
}

// Fixture seam: caller owns the private parent. O_EXCL refuses replay,
// symlinks and existing partial files. Never remove ambiguous evidence.
// POSIX checks alone do not establish ACL safety.
func writeNativeApprovalExclusive(root string,a poc.NativeLaunchApproval,now time.Time)error{
 deny:=errors.New("native approval publication failed; retain evidence")
 if !privateJournalDir(root) || !a.Matches(a.Binding,a.SupervisorSHA,a.RunnerUID,a.RunnerGID,now){return deny}
 if _,err:=os.Lstat(filepath.Join(root,a.Binding.Stage));!os.IsNotExist(err){return deny}
 raw,err:=json.Marshal(a)
 if err!=nil || len(raw)+1>1024{return deny}
 raw=append(raw,'\n')
 f,err:=os.OpenFile(filepath.Join(root,a.Binding.Stage+".approval.json"),os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
 if err!=nil{return deny}
 n,err:=f.Write(raw)
 if err==nil && n==len(raw){err=f.Sync()}else{err=deny}
 closeErr:=f.Close()
 if err!=nil || closeErr!=nil || syncJournalDir(root)!=nil || !privateJournalDir(root){return deny}
 return nil
}
