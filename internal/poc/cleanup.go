package poc

import "time"

// CleanupRecord is a proof model, not an authoritative persisted inventory.
// All IDs must come from a verified ownership ledger in a future implementation.
type CleanupRecord struct {
	RepoID, RunnerID int64
	ScaleSetID int
	RunnerName, OwnerID string
	LaunchFenced, ProcessExited, TerminalObserved bool
}

type CleanupObservation struct {
	RepoID, RunnerID int64
	ScaleSetID int
	RunnerName, OwnerID string
	Status string
	Busy *bool
	ObservedAt time.Time
}

type CleanupDecision string
const (
	Quarantine CleanupDecision = "quarantine"
	Retain CleanupDecision = "retain"
	ReviewCandidate CleanupDecision = "review-candidate"
)

// ReviewCleanup NEVER authorizes deletion. It identifies only a conservative
// offline candidate for a separate, fresh verification and manual review.
func ReviewCleanup(record CleanupRecord, observed CleanupObservation, now time.Time) CleanupDecision {
	if record.RepoID<=0 || record.RunnerID<=0 || record.ScaleSetID<=0 || record.RunnerName=="" || record.OwnerID=="" ||
		record.RepoID!=observed.RepoID || record.RunnerID!=observed.RunnerID ||
		record.ScaleSetID!=observed.ScaleSetID || record.RunnerName!=observed.RunnerName || record.OwnerID!=observed.OwnerID {
		return Quarantine
	}
	if observed.ObservedAt.IsZero() || observed.ObservedAt.After(now) || now.Sub(observed.ObservedAt)>30*time.Second || observed.Busy==nil {
		return Quarantine
	}
	if *observed.Busy || observed.Status=="online" {return Retain}
	if observed.Status!="offline" {return Quarantine}
	if !record.LaunchFenced || !record.ProcessExited || !record.TerminalObserved {return Quarantine}
	return ReviewCandidate
}
