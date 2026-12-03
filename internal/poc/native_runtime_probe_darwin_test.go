//go:build darwin

package poc

import ("context";"strings";"testing")
func TestNativePinnedRuntimeProbeHostGuard(t *testing.T){
 v,err:=ProbeNativePinnedRuntime(context.Background(),strings.NewReader("not archive"))
 if err==nil || v.LiveLaunchEnabled || v.ArchiveVerified || v.Phase!="host_guard"{t.Fatal("uninstalled probe accepted")}
}

func TestNativePinnedRuntimeProbeV2HostGuard(t *testing.T){
 v,err:=ProbeNativePinnedRuntimeV2(context.Background(),strings.NewReader("not archive"))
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
