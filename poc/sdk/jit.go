package sdk

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"

	"github.com/actions/scaleset"
)

type jitBackend interface {
	GenerateJitRunnerConfig(context.Context,*scaleset.RunnerScaleSetJitRunnerSetting,int)(*scaleset.RunnerScaleSetJitRunnerConfig,error)
}

var runnerName = regexp.MustCompile(`^fleet-p00-[a-z0-9-]{1,48}$`)

// jitAttempt is a process-local proof of a single attempt. It deliberately
// cannot retry ambiguous failures. Production must persist reservations and
// reconcile remote ownership before restarting. It never stores the config.
type jitAttempt struct {
	mu sync.Mutex
	attempted bool
}

func (a *jitAttempt) issue(ctx context.Context, backend jitBackend, setID int, name string, consume func(string) error) error {
	if setID <= 0 || !runnerName.MatchString(name) || consume == nil {
		return errors.New("invalid JIT request")
	}
	a.mu.Lock()
	if a.attempted {
		a.mu.Unlock()
		return errors.New("JIT already attempted; reconcile before retry")
	}
	a.attempted = true
	a.mu.Unlock()

	response, err := backend.GenerateJitRunnerConfig(ctx,&scaleset.RunnerScaleSetJitRunnerSetting{Name:name,WorkFolder:"_work"},setID)
	if err != nil || response == nil || response.Runner == nil || response.Runner.ID <= 0 ||
		response.Runner.Name != name || response.Runner.RunnerScaleSetID != setID ||
		strings.TrimSpace(response.EncodedJITConfig) == "" {
		return errors.New("JIT outcome unknown or invalid; reconcile before retry")
	}
	// Only the intended consumer receives the opaque credential.
	// Go strings cannot guarantee memory zeroization.
	config := response.EncodedJITConfig
	response.EncodedJITConfig = ""
	if err := consume(config); err != nil {
		return errors.New("JIT consumer failed; reconcile before retry")
	}
	return nil
}
