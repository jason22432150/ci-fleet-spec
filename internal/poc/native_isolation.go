package poc

// Fixed P00 installation paths. The supervisor installation and its evidence
// parent are operator-provisioned, root-owned and never writable by Runner.
const NativeSupervisorInstallPath = "/Library/Application Support/CI-Fleet/p00/p00-job-supervisor"
const NativeSupervisorEvidenceRoot = "/Library/Application Support/CI-Fleet/p00/evidence"
// Separate operator-provisioned root; never grant ACL to the evidence tree.
const NativeSupervisorRuntimeRoot = "/Library/Application Support/CI-Fleet/p00/runtime"
const NativeRunnerHome = "/Users/cifleet"
// A separate, versioned read-only command; not a valid launch supervisor.
const NativeRuntimeDiagnosticPath = "/Library/Application Support/CI-Fleet/p00/diagnostics-v1/p00-runtime-inspect"

type NativeIsolationEvidence struct {
 RunnerIdentity bool `json:"runner_identity"`
 NoPrivilegedGroups bool `json:"no_privileged_groups"`
 EvidenceReadDenied bool `json:"evidence_read_denied"`
 EvidenceWriteDenied bool `json:"evidence_write_denied"`
}

func(e NativeIsolationEvidence)Valid()bool{
 return e.RunnerIdentity && e.NoPrivilegedGroups && e.EvidenceReadDenied && e.EvidenceWriteDenied
}
