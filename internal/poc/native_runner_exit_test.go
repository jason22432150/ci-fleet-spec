package poc

import (
	"os"
	"os/exec"
	"strconv"
	"testing"
)

func TestNativeRunnerExitChild(t *testing.T) {
	if value := os.Getenv("P00_NATIVE_EXIT_TEST"); value != "" {
		code, err := strconv.Atoi(value)
		if err != nil {
			os.Exit(99)
		}
		os.Exit(code)
	}
}

func TestObserveNativeRunnerExit(t *testing.T) {
	if got := ObserveNativeRunnerExit(nil); got.Code != -1 || got.Reason != "exit_unverified" {
		t.Fatal("missing state accepted")
	}
	cases := []struct {
		code int
		reason string
	}{
		{0, "success"},
		{1, "terminated_error"},
		{2, "retryable_error"},
		{3, "runner_updating"},
		{4, "run_once_runner_updating"},
		{5, "session_conflict"},
		{6, "configuration_refreshed"},
		{7, "version_deprecated"},
		{42, "unknown_exit"},
	}
	for _, tc := range cases {
		t.Run(tc.reason, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestNativeRunnerExitChild$")
			cmd.Env = append(os.Environ(), "P00_NATIVE_EXIT_TEST="+strconv.Itoa(tc.code))
			if err := cmd.Start(); err != nil {
				t.Fatal("fixture start failed")
			}
			evidence, err := WaitJobProcess(cmd)
			if !evidence.Started || !evidence.Exited || evidence.ExitZero != (tc.code == 0) || (err == nil) != (tc.code == 0) {
				t.Fatal("natural wait policy changed")
			}
			got := ObserveNativeRunnerExit(cmd.ProcessState)
			if got.Code != tc.code || got.Reason != tc.reason {
				t.Fatal("unexpected exit observation")
			}
		})
	}
}
