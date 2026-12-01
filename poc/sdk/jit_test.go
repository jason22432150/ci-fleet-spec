package sdk

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/actions/scaleset"
)

type fakeJIT struct {
	calls atomic.Int32
	response *scaleset.RunnerScaleSetJitRunnerConfig
	err error
}
func (f *fakeJIT) GenerateJitRunnerConfig(_ context.Context,s *scaleset.RunnerScaleSetJitRunnerSetting,id int)(*scaleset.RunnerScaleSetJitRunnerConfig,error) {
	f.calls.Add(1)
	if s.Name != "fleet-p00-test" || s.WorkFolder != "_work" || id != 7 { return nil,errors.New("bad request") }
	return f.response,f.err
}
func validJIT() *scaleset.RunnerScaleSetJitRunnerConfig {
	return &scaleset.RunnerScaleSetJitRunnerConfig{Runner:&scaleset.RunnerReference{ID:8,Name:"fleet-p00-test",RunnerScaleSetID:7},EncodedJITConfig:"fake-sensitive-jit"}
}
func TestJITSingleAttempt(t *testing.T) {
	f := &fakeJIT{response:validJIT()}
	var a jitAttempt
	var successes, consumers atomic.Int32
	var wg sync.WaitGroup
	for i:=0;i<8;i++ {
		wg.Add(1)
		go func(){
			defer wg.Done()
			if a.issue(context.Background(),f,7,"fleet-p00-test",func(secret string) error {
				if secret != "fake-sensitive-jit" { t.Error("incorrect config") }
				consumers.Add(1)
				return nil
			})==nil { successes.Add(1) }
		}()
	}
	wg.Wait()
	if f.calls.Load()!=1 || consumers.Load()!=1 || successes.Load()!=1 || f.response.EncodedJITConfig!="" { t.Fatal("single attempt/consumption invariant failed") }
}
func TestJITInvalidAndAmbiguousResponses(t *testing.T) {
	mismatch:=validJIT(); mismatch.Runner.RunnerScaleSetID=9
	empty:=validJIT(); empty.EncodedJITConfig=""
	for _, f := range []*fakeJIT{{err:errors.New("fake-sensitive-jit")},{},{response:&scaleset.RunnerScaleSetJitRunnerConfig{}},{response:mismatch},{response:empty}} {
		var a jitAttempt
		consume:=func(string)error{t.Error("invalid response reached consumer");return nil}
		err:=a.issue(context.Background(),f,7,"fleet-p00-test",consume)
		if err==nil || strings.Contains(err.Error(),"fake-sensitive-jit") { t.Fatal("expected sanitized failure") }
		if a.issue(context.Background(),f,7,"fleet-p00-test",consume)==nil || f.calls.Load()!=1 { t.Fatal("ambiguous request retried") }
	}
}
func TestJITConsumerFailure(t *testing.T) {
	f:=&fakeJIT{response:validJIT()}
	var a jitAttempt
	err:=a.issue(context.Background(),f,7,"fleet-p00-test",func(secret string)error{return errors.New(secret)})
	if err==nil || strings.Contains(err.Error(),"fake-sensitive-jit") || f.response.EncodedJITConfig!="" { t.Fatal("consumer failure leaked credential") }
}
