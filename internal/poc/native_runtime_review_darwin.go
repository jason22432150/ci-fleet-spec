//go:build darwin

package poc

import (
 "context"
 "errors"
 "io"
 "os"
 "os/user"
 "path/filepath"
 "runtime"
 "strconv"
)

const NativeRuntimeReviewInstallPath="/Library/Application Support/CI-Fleet/p00/diagnostics-v3/p00-runtime-review"

// Read-only evidence about the retained v1 fixture. No readiness flag,
// credential input or authorization. Counts and verified fields describe
// individual observations, not a replay of the historical failure.
type NativeRuntimeReviewObservation struct {
 Phase string `json:"phase"`
 ACLFailurePhase string `json:"acl_failure_phase,omitempty"`
 IdentityVerified bool `json:"identity_verified"`
 UIDSnapshot *NativeUIDObservation `json:"uid_snapshot,omitempty"`
 ProductionNamespaceAbsentVerified bool `json:"production_namespace_absent_verified"`
 ProductionPublicationAbsentVerified bool `json:"production_publication_absent_verified"`
 FixtureReservationAbsentVerified bool `json:"fixture_reservation_absent_verified"`
 ArchiveVerified bool `json:"archive_verified"`
 ManifestEntries int `json:"manifest_entries"`
 ListenerSHA string `json:"listener_sha256"`
 PrivatePreflightVerified bool `json:"private_preflight_verified"`
 LiveLaunchEnabled bool `json:"live_launch_enabled"`
}

// Distinct executable authority; accepts only the independently pinned
// archive from stdin and inspects the fixed retained fixture. No write,
// chmod, reservation, account change, Runner start, signal or cleanup.
func ReviewRetainedNativeRuntime(ctx context.Context,archive io.Reader)(NativeRuntimeReviewObservation,error){
 v:=NativeRuntimeReviewObservation{Phase:"host_guard"}
 deny:=errors.New("retained runtime review incomplete; retain fixture")
 if runtime.GOARCH!="amd64" || os.Getuid()!=0 || os.Geteuid()!=0 || ctx.Err()!=nil || archive==nil{return v,deny}
 exe,err:=os.Executable()
 if err!=nil || exe!=NativeRuntimeReviewInstallPath || !nativeRuntimeDiagnosticMetadata(exe,0) ||
  !verifyNativeRuntimeAncestors(ctx,filepath.Dir(exe),0700) ||
  !inspectNativeRuntimeACL(ctx,exe,"cifleet",""){return v,deny}
 if !verifyNativeRuntimeAncestors(ctx,filepath.Dir(nativeRuntimeProbeBase),0755) ||
  !verifyNativeRuntimeAncestors(ctx,NativeSupervisorEvidenceRoot,0700){return v,deny}
 v.Phase="identity"
 u,err:=user.Lookup("cifleet");if err!=nil{return v,deny}
 uid,e1:=strconv.ParseUint(u.Uid,10,31);gid,e2:=strconv.ParseUint(u.Gid,10,31)
 owner:=nativeRuntimeOwner{int(uid),int(gid)}
 if e1!=nil || e2!=nil || !nativeRuntimeAccountMatches("cifleet",owner){return v,deny}
 v.IdentityVerified=true
 // Observe independently; a nonzero/unknown UID result never enables
 // a mutation, but must not suppress the read-only evidence collection.
 if o,err:=ObserveNativeUID(uid);err==nil && o.Valid(){v.UIDSnapshot=&o}
 _,err=os.Lstat(NativeSupervisorRuntimeRoot)
 v.ProductionNamespaceAbsentVerified=os.IsNotExist(err)
 _,err=os.Lstat(filepath.Join(NativeSupervisorEvidenceRoot,nativeRuntimePublicationSlot))
 v.ProductionPublicationAbsentVerified=os.IsNotExist(err)
 namespace:=filepath.Join(nativeRuntimeProbeBase,"runtime")
 evidence:=filepath.Join(nativeRuntimeProbeBase,"evidence")
 stage:=filepath.Join(namespace,nativeRuntimeProbeStage)
 v.Phase="fixture_evidence_ancestors"
 if !verifyNativeRuntimeAncestors(ctx,evidence,0700){return v,deny}
 _,err=os.Lstat(filepath.Join(evidence,nativeRuntimePublicationSlot))
 v.FixtureReservationAbsentVerified=os.IsNotExist(err)
 v.Phase="fixture_stage_ancestors"
 // Do not inspect contents of an exposed or untrusted stage. Preserve
 // partial ACL or reservation state; no attempt to make it private again.
 if !verifyNativeRuntimeAncestors(ctx,stage,0700){return v,deny}
 v.Phase="archive"
 m,err:=DerivePinnedMacX64RunnerManifest(archive)
 if err!=nil || ctx.Err()!=nil || !nativeRuntimeNamespaceClear(m){return v,deny}
 v.ArchiveVerified=true;v.ManifestEntries=m.EntryCount();v.ListenerSHA=m.ListenerDigest()
 v.Phase="private_preflight"
 if err:=inspectNativePrivateRuntimeACL(ctx,m,namespace,evidence,nativeRuntimeProbeStage,"cifleet",owner);err!=nil{
  if failure,ok:=err.(nativeRuntimeACLFailure);ok{v.ACLFailurePhase=string(failure)}
  return v,deny
 }
 if !verifyNativeRuntimeAncestors(ctx,stage,0700) || !verifyNativeRuntimeAncestors(ctx,evidence,0700) ||
  !nativeRuntimeAccountMatches("cifleet",owner) || ctx.Err()!=nil{return v,deny}
 // Reobserve fence absence after the scan; absence is not a reservation.
 _,err=os.Lstat(filepath.Join(evidence,nativeRuntimePublicationSlot))
 v.FixtureReservationAbsentVerified=v.FixtureReservationAbsentVerified && os.IsNotExist(err)
 v.PrivatePreflightVerified=true
 v.Phase="complete"
 return v,nil
}
