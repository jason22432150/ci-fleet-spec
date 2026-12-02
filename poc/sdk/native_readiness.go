package sdk

// NativeReadiness describes only read-only local input validation. It is
// deliberately not a launch permit, approval or end-to-end readiness claim.
type NativeReadiness struct {
 HostVerified bool `json:"host_verified"`
 SupervisorPinVerified bool `json:"supervisor_pin_verified"`
 EvidenceSlotAvailable bool `json:"evidence_slot_available"`
 ArchiveVerified bool `json:"archive_verified"`
 ListenerVerified bool `json:"listener_verified"`
 Stage string `json:"stage"`
 ListenerSHA string `json:"listener_sha256"`
 SupervisorSHA string `json:"supervisor_sha256"`
 RunnerUID int `json:"runner_uid"`
 RunnerGID int `json:"runner_gid"`
 LiveLaunchEnabled bool `json:"live_launch_enabled"`
}
