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
 "os/user"
 "path/filepath"
 "runtime"
 "strconv"
 "syscall"
 "time"
)

const NativeRuntimeProbeInstallPath="/Library/Application Support/CI-Fleet/p00/diagnostics-v2/p00-runtime-probe"
const nativeRuntimeProbeBase="/Library/Application Support/CI-Fleet/p00/runtime-probe-v1"
const nativeRuntimeProbeStage="p00-job-stage.Probe001"
const NativeRuntimeProbeV2InstallPath="/Library/Application Support/CI-Fleet/p00/diagnostics-v4/p00-runtime-probe-v2"
const nativeRuntimeProbeV2Base="/Library/Application Support/CI-Fleet/p00/runtime-probe-v2"
const nativeRuntimeProbeV2Stage="p00-job-stage.Probe002"

// Exact operator opt-in for this fixed credential-free fixture only.
// Never accepted by a live launch or production publication API.
const NativeRuntimeProbeV2RiskAcceptance="--accept-same-uid-diagnostic-risk"

type nativeProbeScope struct{install,base,stage string}
func nativeProbeFixedScope(second bool)nativeProbeScope{
 if second{return nativeProbeScope{NativeRuntimeProbeV2InstallPath,nativeRuntimeProbeV2Base,nativeRuntimeProbeV2Stage}}
 return nativeProbeScope{NativeRuntimeProbeInstallPath,nativeRuntimeProbeBase,nativeRuntimeProbeStage}
}

// The retained first fixture must still have a private root/stage and no
// publication reservation. Its content is checked separately before the
// second fixture is reserved. This is not a reusable publication lease.
func retainedProbeBoundaryVerified(ctx context.Context)bool{
 ns:=filepath.Join(nativeRuntimeProbeBase,"runtime")
 evidence:=filepath.Join(nativeRuntimeProbeBase,"evidence")
 root:=filepath.Join(ns,nativeRuntimeProbeStage,"job-runner")
 if !verifyNativeRuntimeAncestors(ctx,root,0700) ||
  !verifyNativeRuntimeAncestors(ctx,evidence,0700) ||
  !nativeRuntimeSingleStage(ns,nativeRuntimeProbeStage){return false}
 // Explicitly require the intermediate fixture modes too.
 for _,p:=range []struct{path string;mode os.FileMode}{{nativeRuntimeProbeBase,0755},{ns,0755},{filepath.Dir(root),0700}}{
  if !verifyNativeRuntimeAncestors(ctx,p.path,p.mode){return false}
 }
 _,err:=os.Lstat(filepath.Join(evidence,nativeRuntimePublicationSlot))
 return os.IsNotExist(err) && ctx.Err()==nil
}

type NativeRuntimeProbeObservation struct{
 Phase string `json:"phase"`
 ACLFailurePhase string `json:"acl_failure_phase,omitempty"`
 GuardFailure string `json:"guard_failure,omitempty"`
 GuardUIDSnapshot *NativeUIDObservation `json:"guard_uid_snapshot,omitempty"`
 UIDSnapshotBefore *NativeUIDObservation `json:"uid_snapshot_before,omitempty"`
 UIDSnapshotAfter *NativeUIDObservation `json:"uid_snapshot_after,omitempty"`
 UIDNonzeroObserved bool `json:"uid_nonzero_observed"`
 SameUIDDiagnosticRiskAccepted bool `json:"same_uid_diagnostic_risk_accepted"`
 ContainmentVerified bool `json:"containment_verified"`
 ArchiveVerified bool `json:"archive_verified"`
 ManifestEntries int `json:"manifest_entries"`
 ListenerSHA string `json:"listener_sha256"`
 PrivateRuntimeVerified bool `json:"private_runtime_verified"`
 FixtureACLVerified bool `json:"fixture_acl_verified"`
 EffectiveAccessVerified bool `json:"effective_access_verified"`
 VersionVerified bool `json:"version_verified"`
 VersionAttempt *NativeVersionAttemptObservation `json:"version_attempt,omitempty"`
 PostVersionTreeVerified bool `json:"post_version_tree_verified"`
 UIDSnapshotZeroAfter bool `json:"uid_snapshot_zero_after"`
 LiveLaunchEnabled bool `json:"live_launch_enabled"`
}

// Observe the actual counts without classifying process names or claiming
// that any same-UID process is safe. Only the explicitly accepted fixed
// second credential-free fixture may continue on a valid nonzero count.
// Invalid/unavailable observations deny BOTH probes. No production caller.
func recordNativeProbeUID(v *NativeRuntimeProbeObservation,second bool,o NativeUIDObservation,err error)bool{
 v.GuardUIDSnapshot=nil
 if err!=nil || !o.Valid(){v.GuardFailure="uid_snapshot_unverified";return false}
 v.GuardUIDSnapshot=&o
 if v.UIDSnapshotBefore==nil{first:=o;v.UIDSnapshotBefore=&first}
 if o.MatchingProcesses!=0{
  v.UIDNonzeroObserved=true
  if !second || !v.SameUIDDiagnosticRiskAccepted{v.GuardFailure="uid_snapshot_nonzero";return false}
 }
 return true
}

func recordNativeProbeUIDAfter(v *NativeRuntimeProbeObservation)bool{
 if v.GuardUIDSnapshot==nil || !v.GuardUIDSnapshot.Valid(){return false}
 after:=*v.GuardUIDSnapshot
 v.UIDSnapshotAfter=&after
 v.UIDSnapshotZeroAfter=after.MatchingProcesses==0
 return true
}

// Fixed disposable *test scope*, never the production runtime/evidence.
// No credential, arbitrary executable, workflow, GitHub API or cleanup.
// Retain all files even on failure. The operator must approve this
// standalone probe installation and its one-time execution separately.
func ProbeNativePinnedRuntime(ctx context.Context,archive io.Reader)(NativeRuntimeProbeObservation,error){
 return probeNativePinnedRuntime(ctx,archive,false)
}

// A separately installed and explicitly approved one-shot probe. Never
// reuses the retained v1 fixture or consumes the production reservation.
func ProbeNativePinnedRuntimeV2(ctx context.Context,archive io.Reader,acceptance string)(NativeRuntimeProbeObservation,error){
 if acceptance!=NativeRuntimeProbeV2RiskAcceptance{
  return NativeRuntimeProbeObservation{Phase:"operator_consent",GuardFailure:"diagnostic_risk_not_accepted"},errors.New("explicit diagnostic-only same-UID risk acceptance required")
 }
 return probeNativePinnedRuntime(ctx,archive,true)
}
func probeNativePinnedRuntime(ctx context.Context,archive io.Reader,second bool)(NativeRuntimeProbeObservation,error){
 scope:=nativeProbeFixedScope(second)
 v:=NativeRuntimeProbeObservation{Phase:"host_guard"}
 deny:=errors.New("credential-free runtime probe failed; retain fixture")
 if runtime.GOARCH!="amd64" || os.Getuid()!=0 || os.Geteuid()!=0 || ctx.Err()!=nil || archive==nil{return v,deny}
 exe,err:=os.Executable()
 if err!=nil || exe!=scope.install || !nativeRuntimeDiagnosticMetadata(exe,0) ||
  !verifyNativeRuntimeAncestors(ctx,filepath.Dir(exe),0700) || !inspectNativeRuntimeACL(ctx,exe,"cifleet",""){return v,deny}
 // Only the separate second-probe wrapper accepts the fixed opt-in,
 // and only its installed executable reaches this point.
 v.SameUIDDiagnosticRiskAccepted=second
 if !verifyNativeRuntimeAncestors(ctx,filepath.Dir(scope.base),0755) ||
  !verifyNativeRuntimeAncestors(ctx,NativeSupervisorEvidenceRoot,0700){return v,deny}
 u,err:=user.Lookup("cifleet");if err!=nil{return v,deny}
 uid,e1:=strconv.ParseUint(u.Uid,10,31);gid,e2:=strconv.ParseUint(u.Gid,10,31)
 owner:=nativeRuntimeOwner{int(uid),int(gid)}
 if e1!=nil || e2!=nil || !nativeRuntimeAccountMatches("cifleet",owner){return v,deny}
 allowed:=func()bool{
  v.GuardFailure=""
  v.GuardUIDSnapshot=nil
  if ctx.Err()!=nil{v.GuardFailure="context_expired";return false}
  if !nativeRuntimeAccountMatches("cifleet",owner){v.GuardFailure="identity_unverified";return false}
  // Do not touch the real namespace or its one-shot publication record.
  for _,p:=range []string{NativeSupervisorRuntimeRoot,filepath.Join(NativeSupervisorEvidenceRoot,nativeRuntimePublicationSlot)}{
   if _,err:=os.Lstat(p);!os.IsNotExist(err){v.GuardFailure="production_namespace_present_or_unverified";return false}
  }
  if second && !retainedProbeBoundaryVerified(ctx){v.GuardFailure="retained_fixture_unverified";return false}
  o,err:=ObserveNativeUID(uid)
  if !recordNativeProbeUID(&v,second,o,err){return false}
  if ctx.Err()!=nil{v.GuardFailure="context_expired";return false}
  return true
 }
 if !allowed(){return v,deny}
 v.Phase="archive"
 pin,err:=PinnedRunnerPackage("darwin","amd64")
 if err!=nil{return v,deny}
 raw,err:=io.ReadAll(io.LimitReader(archive,pin.Size+1))
 if err!=nil || int64(len(raw))!=pin.Size || ctx.Err()!=nil{return v,deny}
 sum:=sha256.Sum256(raw)
 if hex.EncodeToString(sum[:])!=pin.SHA256{return v,deny}
 m,err:=deriveRunnerManifest(bytes.NewReader(raw),pin)
 if err!=nil || !nativeRuntimeNamespaceClear(m){return v,deny}
 v.ArchiveVerified=true;v.ManifestEntries=m.EntryCount();v.ListenerSHA=m.ListenerDigest()
 if second{
  v.Phase="retained_fixture_preflight"
  if !retainedProbeBoundaryVerified(ctx){v.GuardFailure="retained_fixture_unverified";return v,deny}
  if err:=inspectNativePrivateRuntimeACL(ctx,m,filepath.Join(nativeRuntimeProbeBase,"runtime"),filepath.Join(nativeRuntimeProbeBase,"evidence"),nativeRuntimeProbeStage,"cifleet",owner);err!=nil{
   if failure,ok:=err.(nativeRuntimeACLFailure);ok{v.ACLFailurePhase=string(failure)}
   return v,deny
  }
 }
 v.Phase="reserve_fixture"
 base:=scope.base
 if !allowed() || os.Mkdir(base,0700)!=nil{return v,deny}
 if os.Chmod(base,0755)!=nil || syncSealedDir(filepath.Dir(base))!=nil{return v,deny}
 namespace,evidence:=filepath.Join(base,"runtime"),filepath.Join(base,"evidence")
 for _,p:=range []struct{path string;mode os.FileMode}{{namespace,0755},{evidence,0700}}{
  if os.Mkdir(p.path,0700)!=nil || os.Chmod(p.path,p.mode)!=nil || !verifyNativeRuntimeAncestors(ctx,p.path,p.mode){return v,deny}
 }
 v.Phase="materialize"
 got,err:=reserveNativeRuntimeNamespace(ctx,namespace,scope.stage,bytes.NewReader(raw),pin,0,owner)
 if err!=nil || got.Entries!=m.EntryCount() || got.ListenerSHA!=m.ListenerDigest(){return v,deny}
 v.PrivateRuntimeVerified=true
 v.Phase="fixture_acl"
 if err:=configureNativeRuntimeACLAt(ctx,m,namespace,evidence,scope.stage,"cifleet",owner,allowed);err!=nil{
  if failure,ok:=err.(nativeRuntimeACLFailure);ok{v.ACLFailurePhase=string(failure)}
  return v,deny
 }
 v.FixtureACLVerified=true
 root:=filepath.Join(namespace,scope.stage,"job-runner")
 child:=func(limit time.Duration,exe string,args ...string)(*exec.Cmd,context.Context,context.CancelFunc){
  bounded,cancel:=context.WithTimeout(ctx,limit)
  cmd:=exec.CommandContext(bounded,exe,args...)
  cmd.Dir=root
  // Separate HOME and TMPDIR inside the fixture, not the existing account home.
  cmd.Env=[]string{"HOME="+filepath.Join(root,"_work"),"TMPDIR="+filepath.Join(root,"_work"),"USER=cifleet","LOGNAME=cifleet","PATH=/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL=C"}
  cmd.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:uint32(uid),Gid:uint32(gid),Groups:[]uint32{uint32(gid)}}}
  cmd.Stderr=io.Discard
  return cmd,bounded,cancel
 }
 v.Phase="effective_access"
 if !allowed(){return v,deny}
 // Fixed nonsecret checks: actual read/list/config write and working-dir
 // creation; negative mode/access checks plus root verification afterward.
 // No destructive attempt against payload, existing host data or evidence.
 const script=`set -eu
[ "$(id -u)" = "$2" ] && [ "$(id -ru)" = "$2" ] || exit 10
[ "$(id -g)" = "$3" ] && [ "$(id -rg)" = "$3" ] || exit 11
for g in $(id -G); do [ "$g" != 0 ] && [ "$g" != 80 ] || exit 12; done
/bin/ls "$1/.." >/dev/null
/bin/ls "$1" >/dev/null
test -x "$1/bin/Runner.Listener"
/bin/cat "$1/bin/Runner.Listener" >/dev/null
test ! -w "$1"
test ! -w "$1/bin"
test ! -w "$1/bin/Runner.Listener"
if /bin/ls "$4" >/dev/null 2>&1; then exit 13; fi
for f in .runner .credentials .credentials_rsaparams; do
 printf '%s' synthetic > "$1/$f"
 [ "$(/bin/cat "$1/$f")" = synthetic ]
 : > "$1/$f"
done
for d in _work _diag; do
 (set -C; printf '%s' synthetic > "$1/$d/version-probe")
 [ "$(/bin/cat "$1/$d/version-probe")" = synthetic ]
 /bin/rm "$1/$d/version-probe"
done
`
 cmd,_,stop:=child(30*time.Second,"/bin/sh","-c",script,"fixture",root,strconv.FormatUint(uid,10),strconv.FormatUint(gid,10),evidence)
 cmd.Stdout=io.Discard
 err=cmd.Run();stop()
 if err!=nil || !allowed() || verifyPublishedNativeRuntime(ctx,m,namespace,evidence,scope.stage,"cifleet",owner)!=nil{return v,deny}
 v.EffectiveAccessVerified=true
 v.Phase="version"
 if !allowed(){return v,deny}
 cmd,versionCtx,stop:=child(60*time.Second,filepath.Join(root,"bin","Runner.Listener"),"--version")
 attempt:=observeNativeVersionAttempt(versionCtx,cmd)
 stop()
 v.VersionAttempt=&attempt
 if attempt.Failure!=""{return v,deny}
 v.VersionVerified=true
 v.Phase="post_version"
 // Only the bounded metadata-only _diag exception is allowed here.
 // Other generated runtime data is a failed observation, not removed.
 if verifyRunnerTreeLayoutPolicy(ctx,m,root,0,true,&owner,true)!=nil ||
  !inspectNativePayloadEmptyACL(ctx,m,root) ||
  !verifyNativeRuntimeAncestors(ctx,evidence,0700) ||
  verifyNativeRuntimePublication(ctx,evidence,scope.stage,m.ListenerDigest(),owner,0)!=nil{return v,deny}
 for _,p:=range []string{filepath.Dir(root),root}{
  if !inspectNativeRuntimeACL(ctx,p,"cifleet",nativeRuntimeListRights){return v,deny}
 }
 for _,name:=range nativeRuntimePlaceholders{
  rights:="delete";if nativeRuntimeDirectory(name){rights=""}
  if !inspectNativeRuntimeACL(ctx,filepath.Join(root,name),"cifleet",rights){return v,deny}
 }
 v.PostVersionTreeVerified=true
 if !allowed(){return v,deny}
 if !recordNativeProbeUIDAfter(&v){v.GuardFailure="uid_snapshot_unverified";return v,deny}
 // Completion is only a successful credential-free diagnostic. Neither
 // a zero nor a nonzero observation establishes process containment.
 v.Phase="complete"
 return v,nil
}
