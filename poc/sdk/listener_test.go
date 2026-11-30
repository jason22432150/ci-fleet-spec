package sdk

import (
 "context"
 "errors"
 "testing"

 "github.com/actions/scaleset"
 "github.com/actions/scaleset/listener"
)

type mockListenerClient struct {
 session scaleset.RunnerScaleSetSession
 polls, acks int
 capacity int
}
func (m *mockListenerClient) Session() scaleset.RunnerScaleSetSession { return m.session }
func (m *mockListenerClient) GetMessage(context.Context, int, int) (*scaleset.RunnerScaleSetMessage,error) {
 m.polls++
 return nil, errors.New("unexpected poll")
}
func (m *mockListenerClient) DeleteMessage(context.Context,int) error { m.acks++; return nil }
func (m *mockListenerClient) AcquireJobs(context.Context,[]int64) ([]int64,error) { return nil,errors.New("unexpected acquisition") }
type scaleFunc func(context.Context,*scaleset.RunnerScaleSetMessage) error
func (f scaleFunc) Scale(c context.Context,m *scaleset.RunnerScaleSetMessage) error { return f(c,m) }

func TestListenerRejectsMissingSession(t *testing.T) {
 c := &mockListenerClient{}
 l,err := listener.New(c,listener.Config{ScaleSetID:1,MaxRunners:0})
 if err != nil { t.Fatal(err) }
 err = l.Run(context.Background(),scaleFunc(func(context.Context,*scaleset.RunnerScaleSetMessage) error {
  t.Fatal("invalid session reached scaler"); return nil
 }))
 if err == nil || c.polls != 0 || c.acks != 0 { t.Fatal("missing session not rejected before polling") }
}
