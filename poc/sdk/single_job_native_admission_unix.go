//go:build darwin || linux

package sdk

import (
 "context"
 "errors"
 "io"
 "os"
 "os/user"
 "path/filepath"
 "runtime"
 "strconv"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

// Exact in-memory permit owned by this journal. A copied value or another
// journal's permit cannot initiate the admission. No live CLI constructs
// this object yet. The operator input must come from a trusted root caller.
type nativeAdmissionPermit struct{
 journal *jobJournal
 approval poc.NativeAdmissionApproval
 stage *boundNativeStage
}

// Actual host adapter: no network mutation, no installation, no JIT.
// The expected archive-derived Listener digest and supervisor digest are
// checked against the selected files, not accepted from stage JSON.
// Full package integrity, ACLs and launch-time TOCTOU remain open.
func prepareNativeAdmission(ctx context.Context,j *jobJournal,a poc.NativeAdmissionApproval,archive io.Reader)(*nativeAdmissionPermit,error){
 deny:=errors.New("native admission host prerequisites denied")
 if j==nil || ctx.Err()!=nil || runtime.GOOS!="darwin" || runtime.GOARCH!="amd64" ||
  os.Getuid()!=0 || os.Geteuid()!=0 || archive==nil || !a.ValidAt(time.Now()){return nil,deny}
 u,err:=user.Lookup("cifleet")
 if err!=nil || u.Username!="cifleet" || u.HomeDir!=nativeRunnerHome ||
  u.Uid!=strconv.FormatUint(uint64(a.RunnerUID),10) || u.Gid!=strconv.FormatUint(uint64(a.RunnerGID),10){return nil,deny}
 groups,err:=u.GroupIds()
 if err!=nil{return nil,deny}
 for _,g:=range groups{if g=="0" || g=="80"{return nil,deny}}
 if !trustedSupervisorAncestors(trustedNativeSupervisorPath) ||
  verifySupervisorBinary(trustedNativeSupervisorPath,a.SupervisorSHA,0)!=nil ||
  !trustedSupervisorAncestors(trustedNativeSupervisorPath) ||
  !privateJournalDir(poc.NativeSupervisorEvidenceRoot){return nil,deny}
 // The controller journal must be directly under the protected evidence
 // parent for this first root-invoked P00 path.
 if filepath.Dir(j.dir)!=poc.NativeSupervisorEvidenceRoot{return nil,deny}
 if _,err:=os.Lstat(filepath.Join(poc.NativeSupervisorEvidenceRoot,a.Stage));!os.IsNotExist(err){return nil,deny}
 if verifyProtectedNativeACL(ctx)!=nil{return nil,deny}
 manifest,err:=poc.DerivePinnedMacX64RunnerManifest(archive)
 if err!=nil || manifest.ListenerDigest()!=a.ListenerSHA || ctx.Err()!=nil{return nil,deny}
 stage:=filepath.Join(nativeRunnerHome,a.Stage)
 if poc.VerifyNativeRunnerTree(ctx,manifest,filepath.Join(stage,"job-runner"),int(a.RunnerUID))!=nil{return nil,deny}
 return prepareNativeAdmissionWithDigest(ctx,j,a,stage,manifest.ListenerDigest())
}

// Private fixture seam. Actual callers must use the host adapter above.
// Stage binding starts with only pre-admission fields; no invented IDs.
func prepareNativeAdmissionWithDigest(ctx context.Context,j *jobJournal,a poc.NativeAdmissionApproval,path,digest string)(*nativeAdmissionPermit,error){
 deny:=errors.New("native admission plan not verified")
 if j==nil || ctx.Err()!=nil || !a.ValidAt(time.Now()) || a.ListenerSHA!=digest ||
  filepath.Base(path)!=a.Stage{return nil,deny}
 j.mu.Lock();defer j.mu.Unlock()
 n:=j.record
 if j.failed || n.Phase!="pre_create" || n.TokenExchangeAttempted ||
  n.APICreation || n.NativeAdmissionApproval!=nil || j.admissionPermit!=nil ||
  n.RepositoryID!=a.RepositoryID || n.Label!=a.Label || n.Commit!=a.Commit{return nil,deny}
 info,err:=stageInfo(path,int(a.RunnerUID))
 if err!=nil{return nil,deny}
 stage:=&boundNativeStage{path:path,uid:int(a.RunnerUID),identity:info,
  binding:poc.NativeJobBinding{RepositoryID:a.RepositoryID,Label:a.Label,Commit:a.Commit,Stage:a.Stage,ListenerSHA:digest}}
 stage.listener,err=stage.inspectListener()
 if err!=nil || !stage.fresh() || ctx.Err()!=nil || !a.ValidAt(time.Now()){return nil,deny}
 n.NativeAdmissionApproval=&a
 if j.write(n)!=nil{return nil,deny}
 permit:=&nativeAdmissionPermit{journal:j,approval:a,stage:stage}
 j.admissionPermit=permit
 return permit,nil
}

// Called under j.mu, before token exchange and immediately before the first
// remote mutation. Recheck the pinned stage throughout admission.
func(j *jobJournal)admissionReadyLocked(p *nativeAdmissionPermit)bool{
 return p!=nil && p==j.admissionPermit && p.journal==j && !j.failed &&
  j.record.NativeAdmissionApproval!=nil && *j.record.NativeAdmissionApproval==p.approval &&
  p.approval.ValidAt(time.Now()) && p.stage!=nil && p.stage.fresh()
}
