//go:build darwin

package poc

import (
 "bytes"
 "context"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "runtime"
 "strconv"
 "syscall"
 "time"
)

const NativeVersionOnlyProbeInstallPath="/Library/Application Support/CI-Fleet/p00/diagnostics-v5/p00-version-only-probe"
const nativeVersionOnlyProbeBase="/Library/Application Support/CI-Fleet/p00/runtime-version-only-v1"
const nativeVersionOnlyProbeStage="p00-job-stage.Version3"
// A new local opt-in. Earlier v2 approval is not a reusable permission.
const NativeVersionOnlyRiskAcceptance="--accept-version-only-same-uid-risk"

type NativeVersionOnlyObservation struct{
 NativeRuntimeProbeObservation
 VersionOnlyLayout bool `json:"version_only_layout"`
 RetainedPrivateBoundaryVerified bool `json:"retained_private_boundary_verified"`
 RetainedPublishedBoundaryVerified bool `json:"retained_published_boundary_verified"`
}

// Only inspect the protected boundary of the already published second
// fixture; its writable work/log/config contents are not trusted or read.
// The old reservation is never released, rewritten or reused. This
// observation is not proof that no same-UID process can interfere.
func retainedPublishedProbeBoundaryVerified(ctx context.Context,digest string,owner nativeRuntimeOwner)bool{
 namespace:=filepath.Join(nativeRuntimeProbeV2Base,"runtime")
 evidence:=filepath.Join(nativeRuntimeProbeV2Base,"evidence")
 slot:=filepath.Join(namespace,nativeRuntimeProbeV2Stage)
 root:=filepath.Join(slot,"job-runner")
 if !verifyNativeRuntimeAncestors(ctx,nativeRuntimeProbeV2Base,0755) ||
  !verifyNativeRuntimeAncestors(ctx,namespace,0755) ||
  !verifyNativeRuntimeAncestors(ctx,evidence,0700) ||
  !nativeRuntimeSingleStage(namespace,nativeRuntimeProbeV2Stage) ||
  verifyNativeRuntimePublication(ctx,evidence,nativeRuntimeProbeV2Stage,digest,owner,0)!=nil{return false}
 for _,p:=range []string{slot,root}{
  canonical,err:=filepath.EvalSymlinks(p)
  if err!=nil||canonical!=p{return false}
  info,err:=os.Lstat(p)
  if err!=nil||info.Mode()!=os.ModeDir|0700{return false}
  st,ok:=info.Sys().(*syscall.Stat_t)
  if !ok||st.Uid!=0||!inspectNativeRuntimeACL(ctx,p,"cifleet",nativeRuntimeListRights){return false}
 }
 entries,err:=os.ReadDir(slot)
 if err!=nil||len(entries)!=1||entries[0].Name()!="job-runner"||!entries[0].IsDir(){return false}
 for _,p:=range []string{filepath.Join(evidence,nativeRuntimePublicationSlot),filepath.Join(evidence,nativeRuntimePublicationSlot,"reservation.json")}{
  if !inspectNativeRuntimeACL(ctx,p,"cifleet",""){return false}
 }
 return ctx.Err()==nil
}

// Independent Intel diagnostic only. Fixed account, archive, executable,
// arguments and one exclusive new fixture; no production publication,
// credentials, JIT, remote call, reuse, repair or cleanup. Requires new
// operator-approved installation and execution; keep all old evidence.
func ProbeNativeVersionOnly(ctx context.Context,archive io.Reader,acceptance string)(NativeVersionOnlyObservation,error){
 v:=NativeVersionOnlyObservation{NativeRuntimeProbeObservation:NativeRuntimeProbeObservation{Phase:"operator_consent"},VersionOnlyLayout:true}
 deny:=errors.New("credential-free version-only probe failed; retain all fixtures")
 if acceptance!=NativeVersionOnlyRiskAcceptance{
  v.GuardFailure="diagnostic_risk_not_accepted";return v,deny
 }
 v.Phase="host_guard"
 if runtime.GOARCH!="amd64"||os.Getuid()!=0||os.Geteuid()!=0||ctx.Err()!=nil||archive==nil{return v,deny}
 exe,err:=os.Executable()
 if err!=nil||exe!=NativeVersionOnlyProbeInstallPath||
  !nativeRuntimeDiagnosticMetadata(exe,0)||
  !verifyNativeRuntimeAncestors(ctx,filepath.Dir(exe),0700)||
  !inspectNativeRuntimeACL(ctx,exe,"cifleet",""){return v,deny}
 v.SameUIDDiagnosticRiskAccepted=true
 owner:=nativeRuntimeOwner{502,20}
 if !nativeRuntimeAccountMatches("cifleet",owner)||
  !verifyNativeRuntimeAncestors(ctx,filepath.Dir(nativeVersionOnlyProbeBase),0755)||
  !verifyNativeRuntimeAncestors(ctx,NativeSupervisorEvidenceRoot,0700){return v,deny}
 // Check production absence and preserved v1 boundary before reading
 // the archive. Check the exact v2 reservation with the derived digest
 // before any new reservation and at subsequent guards.
 digest:=""
 allowed:=func()bool{
  v.GuardFailure=""
  v.GuardUIDSnapshot=nil
  v.RetainedPrivateBoundaryVerified=false
  v.RetainedPublishedBoundaryVerified=false
  if ctx.Err()!=nil{v.GuardFailure="context_expired";return false}
  if !nativeRuntimeAccountMatches("cifleet",owner){v.GuardFailure="identity_unverified";return false}
  for _,p:=range []string{NativeSupervisorRuntimeRoot,filepath.Join(NativeSupervisorEvidenceRoot,nativeRuntimePublicationSlot)}{
   if _,err:=os.Lstat(p);!os.IsNotExist(err){v.GuardFailure="production_namespace_present_or_unverified";return false}
  }
  if !retainedProbeBoundaryVerified(ctx){v.GuardFailure="retained_private_fixture_unverified";return false}
  v.RetainedPrivateBoundaryVerified=true
  if digest!=""{
   if !retainedPublishedProbeBoundaryVerified(ctx,digest,owner){v.GuardFailure="retained_published_fixture_unverified";return false}
   v.RetainedPublishedBoundaryVerified=true
  }
  o,err:=ObserveNativeUID(uint64(owner.uid))
  if !recordNativeProbeUID(&v.NativeRuntimeProbeObservation,true,o,err){return false}
  if ctx.Err()!=nil{v.GuardFailure="context_expired";return false}
  return true
 }
 if !allowed(){return v,deny}
 v.Phase="archive"
 pin,err:=PinnedRunnerPackage("darwin","amd64")
 if err!=nil{return v,deny}
 raw,err:=io.ReadAll(io.LimitReader(archive,pin.Size+1))
 if err!=nil||int64(len(raw))!=pin.Size||ctx.Err()!=nil{return v,deny}
 sum:=sha256.Sum256(raw)
 if hex.EncodeToString(sum[:])!=pin.SHA256{return v,deny}
 m,err:=deriveRunnerManifest(bytes.NewReader(raw),pin)
 if err!=nil||!nativeRuntimeNamespaceClear(m){return v,deny}
 digest=m.ListenerDigest()
 v.ArchiveVerified=true;v.ManifestEntries=m.EntryCount();v.ListenerSHA=digest
 v.Phase="retained_fixture_preflight"
 if !allowed(){return v,deny}
 if err:=inspectNativePrivateRuntimeACL(ctx,m,filepath.Join(nativeRuntimeProbeBase,"runtime"),filepath.Join(nativeRuntimeProbeBase,"evidence"),nativeRuntimeProbeStage,"cifleet",owner);err!=nil{
  if failure,ok:=err.(nativeRuntimeACLFailure);ok{v.ACLFailurePhase=string(failure)}
  return v,deny
 }
 v.Phase="reserve_fixture"
 base:=nativeVersionOnlyProbeBase
 if !allowed()||os.Mkdir(base,0700)!=nil{return v,deny}
 if os.Chmod(base,0755)!=nil||syncSealedDir(filepath.Dir(base))!=nil{return v,deny}
 namespace,evidence:=filepath.Join(base,"runtime"),filepath.Join(base,"evidence")
 for _,p:=range []struct{path string;mode os.FileMode}{{namespace,0755},{evidence,0700}}{
  if os.Mkdir(p.path,0700)!=nil||os.Chmod(p.path,p.mode)!=nil||!verifyNativeRuntimeAncestors(ctx,p.path,p.mode){return v,deny}
 }
 v.Phase="materialize"
 got,err:=reserveNativeVersionOnlyNamespace(ctx,namespace,nativeVersionOnlyProbeStage,bytes.NewReader(raw),pin,0,owner)
 if err!=nil||got.Entries!=m.EntryCount()||got.ListenerSHA!=digest{return v,deny}
 v.PrivateRuntimeVerified=true
 v.Phase="fixture_acl"
 if err:=configureNativeRuntimeACLKind(ctx,m,namespace,evidence,nativeVersionOnlyProbeStage,"cifleet",owner,allowed,true);err!=nil{
  if failure,ok:=err.(nativeRuntimeACLFailure);ok{v.ACLFailurePhase=string(failure)}
  return v,deny
 }
 v.FixtureACLVerified=true
 root:=filepath.Join(namespace,nativeVersionOnlyProbeStage,"job-runner")
 child:=func(limit time.Duration,exe string,args ...string)(*exec.Cmd,context.Context,context.CancelFunc){
  bounded,cancel:=context.WithTimeout(ctx,limit)
  cmd:=exec.CommandContext(bounded,exe,args...)
  cmd.Dir=root
  cmd.Env=[]string{"HOME="+filepath.Join(root,"_work"),"TMPDIR="+filepath.Join(root,"_work"),"USER=cifleet","LOGNAME=cifleet","PATH=/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL=C"}
  cmd.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:uint32(owner.uid),Gid:uint32(owner.gid),Groups:[]uint32{uint32(owner.gid)}}}
  // Bound waiting for inherited output pipes; never infer containment.
  cmd.WaitDelay=2*time.Second
  cmd.Stdout,cmd.Stderr=io.Discard,io.Discard
  return cmd,bounded,cancel
 }
 v.Phase="effective_access"
 if !allowed(){return v,deny}
 const script=`set -eu
umask 077
[ "$(id -u)" = "$2" ] && [ "$(id -ru)" = "$2" ] || exit 10
[ "$(id -g)" = "$3" ] && [ "$(id -rg)" = "$3" ] || exit 11
for g in $(id -G); do [ "$g" != 0 ] && [ "$g" != 80 ] || exit 12; done
p="$1"
while [ "$p" != "/" ]; do
 /bin/ls "$p" >/dev/null
 p="$(/usr/bin/dirname "$p")"
done
/bin/ls / >/dev/null
test -x "$1/bin/Runner.Listener"
/bin/cat "$1/bin/Runner.Listener" >/dev/null
test ! -w "$1"
test ! -w "$1/bin"
test ! -w "$1/bin/Runner.Listener"
if /bin/ls "$4" >/dev/null 2>&1; then exit 13; fi
for n in .runner .credentials .credentials_rsaparams .runner_migrated .credentials_migrated .RUNNER; do
 test ! -e "$1/$n"
 test ! -L "$1/$n"
done
for d in _work _diag; do
 (set -C; printf '%s' synthetic > "$1/$d/version-probe")
 [ "$(/bin/cat "$1/$d/version-probe")" = synthetic ]
 /bin/rm "$1/$d/version-probe"
done
`
 cmd,_,stop:=child(30*time.Second,"/bin/sh","-c",script,"fixture",root,strconv.Itoa(owner.uid),strconv.Itoa(owner.gid),evidence)
 err=cmd.Run();stop()
 if err!=nil||!allowed()||verifyPublishedNativeRuntimeKind(ctx,m,namespace,evidence,nativeVersionOnlyProbeStage,"cifleet",owner,true)!=nil{return v,deny}
 v.EffectiveAccessVerified=true
 v.Phase="version"
 if !allowed(){return v,deny}
 cmd,versionCtx,stop:=child(60*time.Second,filepath.Join(root,"bin","Runner.Listener"),"--version")
 attempt:=observeNativeVersionAttempt(versionCtx,cmd)
 stop()
 v.VersionAttempt=&attempt
 v.VersionVerified=attempt.Failure==""
 // Try read-only post-version evidence even on version failure if
 // the guard/context still permits observation. Do not retry execution.
 if allowed(){
  v.PostVersionTreeVerified=verifyPublishedNativeVersionOnlyAfter(ctx,m,namespace,evidence,nativeVersionOnlyProbeStage,"cifleet",owner)==nil
  if allowed(){recordNativeProbeUIDAfter(&v.NativeRuntimeProbeObservation)}
 }
 if !v.VersionVerified{return v,deny}
 v.Phase="post_version"
 if !v.PostVersionTreeVerified||v.UIDSnapshotAfter==nil||v.GuardFailure!=""||ctx.Err()!=nil{return v,deny}
 v.Phase="complete"
 return v,nil
}
