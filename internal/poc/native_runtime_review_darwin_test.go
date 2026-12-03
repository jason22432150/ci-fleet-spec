//go:build darwin

package poc

import (
 "context"
 "strings"
 "testing"
)

func TestRetainedRuntimeReviewHostGuard(t *testing.T){
 v,err:=ReviewRetainedNativeRuntime(context.Background(),strings.NewReader("not archive"))
 if err==nil || v.Phase!="host_guard" || v.LiveLaunchEnabled || v.ArchiveVerified ||
  v.PrivatePreflightVerified || v.UIDSnapshot!=nil || v.FixtureReservationAbsentVerified{t.Fatal("uninstalled review accepted")}
}
