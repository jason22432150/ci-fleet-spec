package poc

import "regexp"

const NativeBoundJobProtocol = "native-job-bound-v1"

var nativeBindingStage = regexp.MustCompile(`^p00-job-stage\.[A-Za-z0-9]{8}$`)
var nativeBindingLabel = regexp.MustCompile(`^ci-fleet-p00-job-[0-9a-f]{24}$`)
var nativeBindingDigest = regexp.MustCompile(`^[0-9a-f]{64}package poc

import "regexp"

const NativeBoundJobProtocol = "native-job-bound-v1"

var nativeBindingStage = regexp.MustCompile(`^p00-job-stage\.[A-Za-z0-9]{8}$`)
var nativeBindingLabel = regexp.MustCompile(`^ci-fleet-p00-job-[0-9a-f]{24}$`)
)

// NativeStageNameValid checks the fixed stage basename, not its ownership.
func NativeStageNameValid(name string)bool{return nativeBindingStage.MatchString(name)}

// Fixed, nonsecret identity supplied by a future authenticated controller.
// The expected listener digest must come from independently verified stage
// preparation, not from an untrusted runner result. A valid shape is not
// proof of ownership, authentication, or permission to launch.
type NativeJobBinding struct {
 RepositoryID int64 `json:"repository_id"`
 SetID int `json:"set_id"`
 RunID int64 `json:"run_id"`
 RequestID int64 `json:"request_id"`
 RunnerID int `json:"runner_id"`
 Label string `json:"label"`
 Commit string `json:"commit"`
 Stage string `json:"stage"`
 ListenerSHA string `json:"listener_sha256"`
}

func(b NativeJobBinding)Valid()bool{
 return b.RepositoryID==appSandboxID && b.SetID>0 && b.RunID>0 && b.RequestID>0 && b.RunnerID>0 &&
  nativeBindingLabel.MatchString(b.Label) && immutableSHA.MatchString(b.Commit) &&
  nativeBindingStage.MatchString(b.Stage) && nativeBindingDigest.MatchString(b.ListenerSHA)
}

// Supervisor group leadership is not proof of descendant containment.
// PID is an observation, not a reusable process-control handle.
type NativeJobIntent struct {
 Protocol string `json:"protocol"`
 Binding NativeJobBinding `json:"binding"`
 SupervisorPID int `json:"supervisor_pid"`
 SupervisorPGID int `json:"supervisor_pgid"`
}
type NativeJobStarted struct {
 Intent NativeJobIntent `json:"intent"`
 ChildPID int `json:"child_pid"`
}
type NativeJobExited struct {
 Start NativeJobStarted `json:"start"`
 Process JobProcessEvidence `json:"process"`
}

func(i NativeJobIntent)Valid()bool{
 return i.Protocol==NativeBoundJobProtocol && i.Binding.Valid() &&
  i.SupervisorPID>1 && i.SupervisorPGID==i.SupervisorPID
}

// These checks only compare records against trusted expected identity and
// supervisor PID. They do not authenticate files, prove current PID
// ownership, prove a runner online, or authorize ACK or cleanup.
func MatchesNativeJobStart(expected NativeJobBinding,supervisorPID int,intent NativeJobIntent,start NativeJobStarted)bool{
 return expected.Valid() && intent.Valid() && intent.Binding==expected &&
  intent.SupervisorPID==supervisorPID && start.Intent==intent &&
  start.ChildPID>1 && start.ChildPID!=supervisorPID
}
func MatchesNativeJobExit(expected NativeJobBinding,supervisorPID int,intent NativeJobIntent,start NativeJobStarted,exit NativeJobExited)bool{
 return MatchesNativeJobStart(expected,supervisorPID,intent,start) && exit.Start==start &&
  exit.Process.Started && exit.Process.Exited
}
