package sdk

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/actions/scaleset"
	"github.com/actions/scaleset/listener"
)

type scriptedClient struct {
	session scaleset.RunnerScaleSetSession
	messages []*scaleset.RunnerScaleSetMessage
	polls, capacities, acks []int
	acquired [][]int64
	stop error
}

func (c *scriptedClient) Session() scaleset.RunnerScaleSetSession { return c.session }
func (c *scriptedClient) GetMessage(_ context.Context, last, capacity int) (*scaleset.RunnerScaleSetMessage, error) {
	c.polls = append(c.polls, last)
	c.capacities = append(c.capacities, capacity)
	if len(c.messages) == 0 { return nil, c.stop }
	m := c.messages[0]
	c.messages = c.messages[1:]
	return m, nil
}
func (c *scriptedClient) DeleteMessage(_ context.Context, id int) error {
	c.acks = append(c.acks, id)
	return nil
}
func (c *scriptedClient) AcquireJobs(_ context.Context, ids []int64) ([]int64, error) {
	c.acquired = append(c.acquired, append([]int64(nil), ids...))
	return ids, nil
}

func TestListenerMessageFlow(t *testing.T) {
	stop := errors.New("end of script")
	c := &scriptedClient{
		session: scaleset.RunnerScaleSetSession{SessionID: [16]byte{1}, Statistics: &scaleset.RunnerScaleSetStatistic{TotalAssignedJobs: 1}},
		messages: []*scaleset.RunnerScaleSetMessage{
			nil,
			{MessageID: 7, Statistics: &scaleset.RunnerScaleSetStatistic{TotalAssignedJobs: 2}},
			{MessageID: 8, Statistics: &scaleset.RunnerScaleSetStatistic{TotalAssignedJobs: 2}},
			{MessageID: 9, Statistics: &scaleset.RunnerScaleSetStatistic{TotalAssignedJobs: 0}},
		},
		stop: stop,
	}
	l, err := listener.New(c, listener.Config{ScaleSetID: 1, MaxRunners: 2})
	if err != nil { t.Fatal(err) }
	var ids, desired []int
	last := 0
	err = l.Run(context.Background(), scaleFunc(func(_ context.Context, m *scaleset.RunnerScaleSetMessage) error {
		if m != nil {
			ids = append(ids, m.MessageID)
			last = m.Statistics.TotalAssignedJobs
		}
		desired = append(desired, last)
		return nil
	}))
	if !errors.Is(err, stop) { t.Fatalf("unexpected stop: %v", err) }
	if !reflect.DeepEqual(ids, []int{-1, 7, 8, 9}) ||
		!reflect.DeepEqual(desired, []int{1, 1, 2, 2, 0}) ||
		!reflect.DeepEqual(c.polls, []int{0, 0, 7, 8, 9}) ||
		!reflect.DeepEqual(c.capacities, []int{2, 2, 2, 2, 2}) ||
		!reflect.DeepEqual(c.acks, []int{7, 8, 9}) {
		t.Fatalf("unexpected flow: ids=%v demand=%v polls=%v capacity=%v acks=%v", ids, desired, c.polls, c.capacities, c.acks)
	}
}

func TestListenerProcessingFailureLeavesMessageUnacked(t *testing.T) {
	fail := errors.New("simulated processing failure")
	c := &scriptedClient{
		session: scaleset.RunnerScaleSetSession{SessionID: [16]byte{1}, Statistics: &scaleset.RunnerScaleSetStatistic{}},
		messages: []*scaleset.RunnerScaleSetMessage{{MessageID: 11, Statistics: &scaleset.RunnerScaleSetStatistic{TotalAssignedJobs: 1}}},
		stop: errors.New("unexpected extra poll"),
	}
	l, err := listener.New(c, listener.Config{ScaleSetID: 1, MaxRunners: 1})
	if err != nil { t.Fatal(err) }
	err = l.Run(context.Background(), scaleFunc(func(_ context.Context, m *scaleset.RunnerScaleSetMessage) error {
		if m.MessageID == 11 { return fail }
		return nil
	}))
	if !errors.Is(err, fail) || len(c.acks) != 0 || len(c.polls) != 1 {
		t.Fatalf("failed message must remain unacked: err=%v acks=%v polls=%v", err, c.acks, c.polls)
	}
}
