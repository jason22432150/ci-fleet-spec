//go:build darwin

package poc

import ("context";"errors";"strings";"testing")
func TestNativePinnedRuntimeProbeHostGuard(t *testing.T){
 v,err:=ProbeNativePinnedRuntime(context.Background(),strings.NewReader("not archive"))
 if err==nil || v.LiveLaunchEnabled || v.ArchiveVerified || v.Phase!="host_guard"{t.Fatal("uninstalled probe accepted")}
}

func TestNativePinnedRuntimeProbeV2HostGuard(t *testing.T){
 v,err:=ProbeNativePinnedRuntimeV2(context.Background(),strings.NewReader("not archive"),NativeRuntimeProbeV2RiskAcceptance)
 if err==nil || v.LiveLaunchEnabled || v.ArchiveVerified || v.Phase!="host_guard" ||
  v.PrivateRuntimeVerified || v.GuardUIDSnapshot!=nil{t.Fatal("uninstalled second probe accepted")}
}

func TestNativeProbeFixedScope(t *testing.T){
 a,b:=nativeProbeFixedScope(false),nativeProbeFixedScope(true)
 if a.install!=NativeRuntimeProbeInstallPath || a.base!=nativeRuntimeProbeBase || a.stage!=nativeRuntimeProbeStage ||
  b.install!="/Library/Application Support/CI-Fleet/p00/diagnostics-v4/p00-runtime-probe-v2" ||
  b.base!="/Library/Application Support/CI-Fleet/p00/runtime-probe-v2" ||
  b.stage!="p00-job-stage.Probe002" || !NativeStageNameValid(b.stage) ||
  a.install==b.install || a.base==b.base || a.stage==b.stage{t.Fatal("probe scope collision")}
}

func TestNativeProbeV2ConsentRequired(t *testing.T){
 for _,arg:=range []string{"","--reuse","--accept-live-job",NativeRuntimeProbeV2RiskAcceptance+" "} {
  v,err:=ProbeNativePinnedRuntimeV2(context.Background(),strings.NewReader("not archive"),arg)
  if err==nil || v.Phase!="operator_consent" || v.GuardFailure!="diagnostic_risk_not_accepted" ||
   v.SameUIDDiagnosticRiskAccepted || v.ArchiveVerified || v.LiveLaunchEnabled || v.ContainmentVerified{t.Fatal("wrong consent accepted")}
 }
}

func TestNativeProbeUIDDiagnosticPolicy(t *testing.T){
 zero:=NativeUIDObservation{SnapshotOnly:true}
 nine:=NativeUIDObservation{MatchingProcesses:9,RealMatches:9,EffectiveMatches:9,SnapshotOnly:true}
 mixed:=NativeUIDObservation{MatchingProcesses:3,RealMatches:2,EffectiveMatches:2,SnapshotOnly:true}
 invalid:=NativeUIDObservation{MatchingProcesses:2,RealMatches:0,EffectiveMatches:0,SnapshotOnly:true}
 for _,tc:=range []struct{name string;second,accepted bool;o NativeUIDObservation;err error;want bool;failure string}{
  {"v1 zero",false,false,zero,nil,true,""},
  {"v1 nonzero",false,false,nine,nil,false,"uid_snapshot_nonzero"},
  {"v1 cannot inherit consent",false,true,nine,nil,false,"uid_snapshot_nonzero"},
  {"v2 missing consent",true,false,nine,nil,false,"uid_snapshot_nonzero"},
  {"v2 accepted zero",true,true,zero,nil,true,""},
  {"v2 accepted nine",true,true,nine,nil,true,""},
  {"v2 valid mixed",true,true,mixed,nil,true,""},
  {"v2 invalid schema",true,true,invalid,nil,false,"uid_snapshot_unverified"},
  {"v2 unknown snapshot",true,true,NativeUIDObservation{},nil,false,"uid_snapshot_unverified"},
  {"v2 failed snapshot",true,true,nine,errors.New("unavailable"),false,"uid_snapshot_unverified"},
  {"v1 invalid schema",false,false,invalid,nil,false,"uid_snapshot_unverified"},
 }{t.Run(tc.name,func(t *testing.T){
  v:=NativeRuntimeProbeObservation{SameUIDDiagnosticRiskAccepted:tc.accepted}
  if recordNativeProbeUID(&v,tc.second,tc.o,tc.err)!=tc.want || v.GuardFailure!=tc.failure{t.Fatal("UID policy mismatch")}
  if v.LiveLaunchEnabled || v.ContainmentVerified || v.UIDSnapshotZeroAfter || v.UIDSnapshotAfter!=nil{t.Fatal("observation became authorization or final result")}
  if tc.err!=nil || !tc.o.Valid(){
   if v.GuardUIDSnapshot!=nil || v.UIDSnapshotBefore!=nil || recordNativeProbeUIDAfter(&v){t.Fatal("unverified snapshot recorded")}
  }else if v.GuardUIDSnapshot==nil || *v.GuardUIDSnapshot!=tc.o || v.UIDSnapshotBefore==nil ||
   *v.UIDSnapshotBefore!=tc.o || v.UIDNonzeroObserved!=(tc.o.MatchingProcesses!=0){t.Fatal("count changed")}
 })}
}

func TestNativeProbeUIDBeforeAfterTruthful(t *testing.T){
 first:=NativeUIDObservation{MatchingProcesses:8,RealMatches:8,EffectiveMatches:8,SnapshotOnly:true}
 last:=NativeUIDObservation{MatchingProcesses:9,RealMatches:9,EffectiveMatches:9,SnapshotOnly:true}
 zero:=NativeUIDObservation{SnapshotOnly:true}
 for _,after:=range []NativeUIDObservation{last,zero}{
  v:=NativeRuntimeProbeObservation{SameUIDDiagnosticRiskAccepted:true}
  if !recordNativeProbeUID(&v,true,first,nil) || !recordNativeProbeUID(&v,true,after,nil) ||
   !recordNativeProbeUIDAfter(&v){t.Fatal("valid diagnostic observations rejected")}
  if *v.UIDSnapshotBefore!=first || *v.UIDSnapshotAfter!=after || !v.UIDNonzeroObserved ||
   v.UIDSnapshotZeroAfter!=(after.MatchingProcesses==0) || v.ContainmentVerified || v.LiveLaunchEnabled{t.Fatal("misleading final evidence")}
 }
}
