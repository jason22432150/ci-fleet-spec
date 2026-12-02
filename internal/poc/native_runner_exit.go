package poc

import "os"

// NativeRunnerExitObservation is local diagnostic evidence for the pinned
// official runner v2.338.2 return codes. It is not a job receipt, a process
// containment proof, or permission to restart or remove remote resources.
type NativeRunnerExitObservation struct {
	Code   int    `json:"code"`
	Reason string `json:"reason"`
}

// ObserveNativeRunnerExit uses the already-waited direct child's OS state.
// Unknown and signal exits remain unverified. No raw error or output is kept.
func ObserveNativeRunnerExit(state *os.ProcessState) NativeRunnerExitObservation {
	if state == nil || !state.Exited() {
		return NativeRunnerExitObservation{Code: -1, Reason: "exit_unverified"}
	}
	return classifyNativeRunnerExit(state.ExitCode())
}

func classifyNativeRunnerExit(code int) NativeRunnerExitObservation {
	reason := "unknown_exit"
	switch code {
	case 0:
		reason = "success"
	case 1:
		reason = "terminated_error"
	case 2:
		reason = "retryable_error"
	case 3:
		reason = "runner_updating"
	case 4:
		reason = "run_once_runner_updating"
	case 5:
		reason = "session_conflict"
	case 6:
		reason = "configuration_refreshed"
	case 7:
		reason = "version_deprecated"
	}
	return NativeRunnerExitObservation{Code: code, Reason: reason}
}
