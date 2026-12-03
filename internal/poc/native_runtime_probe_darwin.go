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

type NativeRuntimeProbeObservation struct{
 Phase string `json:"phase"`
 ACLFailurePhase string `json:"acl_failure_phase,omitempty"`
 GuardFailure string `json:"guard_failure,omitempty"`
 ArchiveVerified bool `json:"archive_verified"`
 ManifestEntries int `json:"manifest_entries"`
 ListenerSHA string `json:"listener_sha256"`
 PrivateRuntimeVerified bool `json:"private_runtime_verified"`
 FixtureACLVerified bool `json:"fixture_acl_verified"`
 EffectiveAccessVerified bool `json:"effective_access_verified"`
 VersionVerified bool `json:"version_verified"`
 PostVersionTreeVerified bool `json:"post_version_tree_verified"`
 UIDSnapshotZeroAfter bool `json:"uid_snapshot_zero_after"`
 LiveLaunchEnabled bool `json:"live_launch_enabled"`
}

// Fixed disposable *test scope*, never the production runtime/evidence.
// No credential, arbitrary executable, workflow, GitHub API or cleanup.
// Retain all files even on failure. The operator must approve this
// standalone probe installation and its one-time execution separately.
func ProbeNativePinnedRuntime(ctx context.Context,archive io.Reader)(NativeRuntimeProbeObservation,error){
 v:=NativeRuntimeProbeObservation{Phase:"host_guard"}
 deny:=errors.New("credential-free runtime probe failed; retain fixture")
 if runtime.GOARCH!="amd64" || os.Getuid()!=0 || os.Geteuid()!=0 || ctx.Err()!=nil || archive==nil{return v,deny}
 exe,err:=os.Executable()
 if err!=nil || exe!=NativeRuntimeProbeInstallPath || !nativeRuntimeDiagnosticMetadata(exe,0) ||
  !verifyNativeRuntimeAncestors(ctx,filepath.Dir(exe),0700) || !inspectNativeRuntimeACL(ctx,exe,"cifleet",""){return v,deny}
 if !verifyNativeRuntimeAncestors(ctx,filepath.Dir(nativeRuntimeProbeBase),0755) ||
  !verifyNativeRuntimeAncestors(ctx,NativeSupervisorEvidenceRoot,0700){return v,deny}
 u,err:=user.Lookup("cifleet");if err!=nil{return v,deny}
 uid,e1:=strconv.ParseUint(u.Uid,10,31);gid,e2:=strconv.ParseUint(u.Gid,10,31)
 owner:=nativeRuntimeOwner{int(uid),int(gid)}
 if e1!=nil || e2!=nil || !nativeRuntimeAccountMatches("cifleet",owner){return v,deny}
 allowed:=func()bool{
  v.GuardFailure=""
  if ctx.Err()!=nil{v.GuardFailure="context_expired";return false}
  if !nativeRuntimeAccountMatches("cifleet",owner){v.GuardFailure="identity_unverified";return false}
  // Do not touch the real namespace or its one-shot publication record.
  for _,p:=range []string{NativeSupervisorRuntimeRoot,filepath.Join(NativeSupervisorEvidenceRoot,nativeRuntimePublicationSlot)}{
   if _,err:=os.Lstat(p);!os.IsNotExist(err){v.GuardFailure="production_namespace_present_or_unverified";return false}
  }
  o,err:=ObserveNativeUID(uid)
  if err!=nil || !o.Valid(){v.GuardFailure="uid_snapshot_unverified";return false}
  if o.MatchingProcesses!=0{v.GuardFailure="uid_snapshot_nonzero";return false}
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
 v.Phase="reserve_fixture"
 base:=nativeRuntimeProbeBase
 if !allowed() || os.Mkdir(base,0700)!=nil{return v,deny}
 if os.Chmod(base,0755)!=nil || syncSealedDir(filepath.Dir(base))!=nil{return v,deny}
 namespace,evidence:=filepath.Join(base,"runtime"),filepath.Join(base,"evidence")
 for _,p:=range []struct{path string;mode os.FileMode}{{namespace,0755},{evidence,0700}}{
  if os.Mkdir(p.path,0700)!=nil || os.Chmod(p.path,p.mode)!=nil || !verifyNativeRuntimeAncestors(ctx,p.path,p.mode){return v,deny}
 }
 v.Phase="materialize"
 got,err:=reserveNativeRuntimeNamespace(ctx,namespace,nativeRuntimeProbeStage,bytes.NewReader(raw),pin,0,owner)
 if err!=nil || got.Entries!=m.EntryCount() || got.ListenerSHA!=m.ListenerDigest(){return v,deny}
 v.PrivateRuntimeVerified=true
 v.Phase="fixture_acl"
 if err:=configureNativeRuntimeACLAt(ctx,m,namespace,evidence,nativeRuntimeProbeStage,"cifleet",owner,allowed);err!=nil{
  if failure,ok:=err.(nativeRuntimeACLFailure);ok{v.ACLFailurePhase=string(failure)}
  return v,deny
 }
 v.FixtureACLVerified=true
 root:=filepath.Join(namespace,nativeRuntimeProbeStage,"job-runner")
 child:=func(limit time.Duration,exe string,args ...string)(*exec.Cmd,context.CancelFunc){
  bounded,cancel:=context.WithTimeout(ctx,limit)
  cmd:=exec.CommandContext(bounded,exe,args...)
  cmd.Dir=root
  // Separate HOME and TMPDIR inside the fixture, not the existing account home.
  cmd.Env=[]string{"HOME="+filepath.Join(root,"_work"),"TMPDIR="+filepath.Join(root,"_work"),"USER=cifleet","LOGNAME=cifleet","PATH=/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL=C"}
  cmd.SysProcAttr=&syscall.SysProcAttr{Credential:&syscall.Credential{Uid:uint32(uid),Gid:uint32(gid),Groups:[]uint32{uint32(gid)}}}
  cmd.Stderr=io.Discard
  return cmd,cancel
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
 cmd,stop:=child(30*time.Second,"/bin/sh","-c",script,"fixture",root,strconv.FormatUint(uid,10),strconv.FormatUint(gid,10),evidence)
 cmd.Stdout=io.Discard
 err=cmd.Run();stop()
 if err!=nil || !allowed() || verifyPublishedNativeRuntime(ctx,m,namespace,evidence,nativeRuntimeProbeStage,"cifleet",owner)!=nil{return v,deny}
 v.EffectiveAccessVerified=true
 v.Phase="version"
 if !allowed(){return v,deny}
 cmd,stop=child(60*time.Second,filepath.Join(root,"bin","Runner.Listener"),"--version")
 var output nativeACLBuffer
 cmd.Stdout=&output
 err=cmd.Run();stop()
 if err!=nil || output.data.String()!=RunnerVersion+"\n"{return v,deny}
 v.VersionVerified=true
 v.Phase="post_version"
 // Only the bounded metadata-only _diag exception is allowed here.
 // Other generated runtime data is a failed observation, not removed.
 if verifyRunnerTreeLayoutPolicy(ctx,m,root,0,true,&owner,true)!=nil ||
  !inspectNativePayloadEmptyACL(ctx,m,root) ||
  !verifyNativeRuntimeAncestors(ctx,evidence,0700) ||
  verifyNativeRuntimePublication(ctx,evidence,nativeRuntimeProbeStage,m.ListenerDigest(),owner,0)!=nil{return v,deny}
 for _,p:=range []string{filepath.Dir(root),root}{
  if !inspectNativeRuntimeACL(ctx,p,"cifleet",nativeRuntimeListRights){return v,deny}
 }
 for _,name:=range nativeRuntimePlaceholders{
  rights:="delete";if nativeRuntimeDirectory(name){rights=""}
  if !inspectNativeRuntimeACL(ctx,filepath.Join(root,name),"cifleet",rights){return v,deny}
 }
 v.PostVersionTreeVerified=true
 if !allowed(){return v,deny}
 v.UIDSnapshotZeroAfter=true
 v.Phase="complete"
 return v,nil
}
