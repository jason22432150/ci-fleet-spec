// cifleet-service-probe is an inert hosted lifecycle probe, not a daemon.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/jason22432150/ci-fleet-spec/internal/service"
)

// Build-time marker for the two hosted integration binaries only.
// The default build preserves the original foreground smoke contract.
var fixtureRole = ""

func main() {
	if os.Getenv("CI")!="true" || os.Getenv("GITHUB_ACTIONS")!="true" || len(os.Args)!=1 {
		fmt.Fprintln(os.Stderr,"hosted offline lifecycle probe only")
		os.Exit(2)
	}
	if fixtureRole!=""&&fixtureRole!="controller"&&fixtureRole!="agent" {
		fmt.Fprintln(os.Stderr,"hosted offline lifecycle probe only")
		os.Exit(2)
	}
	ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM)
	err:=service.RunOfflineProbe(ctx,os.Stdout)
	stop()
	if err!=nil {
		fmt.Fprintln(os.Stderr,"offline service probe unavailable")
		os.Exit(1)
	}
}
