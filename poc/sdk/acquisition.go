package sdk

import (
	"context"
	"errors"
	"strings"

	"github.com/actions/scaleset"
)

type acquirer interface {
	AcquireJobs(context.Context, []int64) ([]int64, error)
}

// acquireAvailable is a P00 adapter for an explicitly scoped, manual-only
// test workflow. Free is an externally reserved budget, not a scheduler.
// No caller should interpret a successful acquisition as a running job.
func acquireAvailable(ctx context.Context, client acquirer, owner, repo string, free int, message *scaleset.RunnerScaleSetMessage) ([]int64, error) {
	if free < 0 || owner == "" || repo == "" {
		return nil, errors.New("invalid acquisition scope or capacity")
	}
	if message == nil || free == 0 {
		return nil, nil
	}
	ids := []int64{}
	seen := map[int64]bool{}
	for _, job := range message.JobAvailableMessages {
		if job == nil || job.RunnerRequestID <= 0 || !strings.EqualFold(job.OwnerName, owner) ||
			!strings.EqualFold(job.RepositoryName, repo) || job.EventName != "workflow_dispatch" {
			continue
		}
		if seen[job.RunnerRequestID] { continue }
		seen[job.RunnerRequestID] = true
		ids = append(ids, job.RunnerRequestID)
		if len(ids) == free { break }
	}
	if len(ids) == 0 { return nil, nil }
	got, err := client.AcquireJobs(ctx, ids)
	if err != nil { return nil, errors.New("acquisition outcome unknown; reconcile before retry") }
	accepted := map[int64]bool{}
	for _, id := range got {
		if !seen[id] || accepted[id] { return nil, errors.New("unexpected acquisition response; reconcile before retry") }
		accepted[id] = true
	}
	return append([]int64(nil), got...), nil
}
