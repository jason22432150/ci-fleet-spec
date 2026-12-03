//go:build darwin

package poc

import ("context";"strings";"testing")
func TestNativePinnedRuntimeProbeHostGuard(t *testing.T){
 v,err:=ProbeNativePinnedRuntime(context.Background(),strings.NewReader("not archive"))
 if err==nil || v.LiveLaunchEnabled || v.ArchiveVerified || v.Phase!="host_guard"{t.Fatal("uninstalled probe accepted")}
}
