package sdk

import (
	"context"
	"testing"

	"github.com/actions/scaleset"
	"github.com/actions/scaleset/listener"
)

// Compile-time contract for the official API; no network or secrets.
type backend interface {
	ListRunnerScaleSets(context.Context, int) ([]scaleset.RunnerScaleSet, error)
	CreateRunnerScaleSet(context.Context, *scaleset.RunnerScaleSet) (*scaleset.RunnerScaleSet, error)
	GenerateJitRunnerConfig(context.Context, *scaleset.RunnerScaleSetJitRunnerSetting, int) (*scaleset.RunnerScaleSetJitRunnerConfig, error)
}

var _ backend = (*scaleset.Client)(nil)

func TestSDKContracts(t *testing.T) {
	stats := scaleset.RunnerScaleSetStatistic{TotalAssignedJobs: 3, TotalRunningJobs: 1}
	if stats.TotalAssignedJobs != 3 {
		t.Fatal("assigned count mismatch")
	}
	if _, err := scaleset.NewClientWithGitHubApp(scaleset.ClientWithGitHubAppConfig{
		GitHubConfigURL: "https://github.com/example/private",
	}); err == nil {
		t.Fatal("missing credentials accepted")
	}
	if err := (&listener.Config{ScaleSetID: 1, MaxRunners: -1}).Validate(); err == nil {
		t.Fatal("negative capacity accepted")
	}
	if err := (&listener.Config{ScaleSetID: 1, MaxRunners: 0}).Validate(); err != nil {
		t.Fatal("zero capacity rejected")
	}
}
