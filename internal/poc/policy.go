// Package poc contains credential-free P00 models, not a production scheduler.
package poc

import "errors"

type Mode string

const (
	CloudOnly Mode = "cloud-only"
	LocalOnly Mode = "local-only"
)

type Target struct {
	Label, OS, Arch, Version string
}

type Request struct {
	Original, Local Target
	Mode Mode
	Private, Trusted, Enabled, Literal, Compatible bool
}

// Route never silently falls back from an explicitly local request.
func Route(r Request) (string, error) {
	if r.Original.Label == "" {
		return "", errors.New("original label required")
	}
	switch r.Mode {
	case CloudOnly:
		return r.Original.Label, nil
	case LocalOnly:
		if !r.Private || !r.Trusted || !r.Enabled || !r.Literal || !r.Compatible {
			return "", errors.New("local route denied; explicit review required")
		}
		if r.Local.Label == "" || r.Original.OS == "" || r.Original.Arch == "" || r.Original.Version == "" ||
			r.Original.OS != r.Local.OS || r.Original.Arch != r.Local.Arch || r.Original.Version != r.Local.Version {
			return "", errors.New("local profile mismatch")
		}
		return r.Local.Label, nil
	default:
		return "", errors.New("unknown route mode")
	}
}

type Snapshot struct {
	Assigned, Capacity, Busy, Starting, Idle, Unknown int
	Draining bool
}

type Plan struct {
	Create int
	// CandidateIdle is advisory only; verify ownership and non-busy state again before cleanup.
	CandidateIdle int
}

// Reconcile is a pure calculation. Unknown and starting runners reserve capacity.
func Reconcile(s Snapshot) (Plan, error) {
	for _, n := range []int{s.Assigned, s.Capacity, s.Busy, s.Starting, s.Idle, s.Unknown} {
		if n < 0 || n > 1000000 {
			return Plan{}, errors.New("invalid count")
		}
	}
	desired := min(s.Assigned, s.Capacity)
	if s.Draining {
		desired = 0
	}
	active := s.Busy + s.Starting + s.Idle + s.Unknown
	return Plan{
		Create: max(0, desired-active),
		CandidateIdle: min(s.Idle, max(0, active-desired)),
	}, nil
}
