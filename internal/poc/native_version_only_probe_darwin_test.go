//go:build darwin

package poc

import (
 "context"
 "strings"
 "testing"
)

func TestNativeVersionOnlyProbeConsentAndHostGuard(t *testing.T){
 for _,arg:=range []string{"",NativeRuntimeProbeV2RiskAcceptance,"--accept-live-job","--reuse",NativeVersionOnlyRiskAcceptance+" "}{
  v,err:=ProbeNativeVersionOnly(context.Background(),strings.NewReader("not archive"),arg)
  if err==nil||v.Phase!="operator_consent"||v.GuardFailure!="diagnostic_risk_not_accepted"||
   v.SameUIDDiagnosticRiskAccepted||v.ArchiveVerified||v.LiveLaunchEnabled||v.ContainmentVerified{t.Fatal("invalid consent accepted")}
 }
 v,err:=ProbeNativeVersionOnly(context.Background(),strings.NewReader("not archive"),NativeVersionOnlyRiskAcceptance)
 if err==nil||v.Phase!="host_guard"||v.ArchiveVerified||v.PrivateRuntimeVerified||
  v.SameUIDDiagnosticRiskAccepted||v.LiveLaunchEnabled||v.ContainmentVerified||v.VersionAttempt!=nil{t.Fatal("uninstalled diagnostic accepted")}
}

func TestNativeVersionOnlyProbeFixedScope(t *testing.T){
 if NativeVersionOnlyProbeInstallPath!="/Library/Application Support/CI-Fleet/p00/diagnostics-v5/p00-version-only-probe"||
  nativeVersionOnlyProbeBase!="/Library/Application Support/CI-Fleet/p00/runtime-version-only-v1"||
  nativeVersionOnlyProbeStage!="p00-job-stage.Version3"||!NativeStageNameValid(nativeVersionOnlyProbeStage){t.Fatal("invalid version-only scope")}
 for _,second:=range []bool{false,true}{
  old:=nativeProbeFixedScope(second)
  if old.install==NativeVersionOnlyProbeInstallPath||old.base==nativeVersionOnlyProbeBase||old.stage==nativeVersionOnlyProbeStage{t.Fatal("scope collision")}
 }
}
