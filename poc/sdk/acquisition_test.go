package sdk

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/actions/scaleset"
)

type fakeAcquire struct {
	calls [][]int64
	result []int64
	err error
}
func (f *fakeAcquire) AcquireJobs(_ context.Context, ids []int64) ([]int64, error) {
	f.calls = append(f.calls, append([]int64(nil), ids...))
	return f.result, f.err
}

func TestAcquireAvailable(t *testing.T) {
	job := func(id int64, owner, repo, event string) *scaleset.JobAvailable {
		return &scaleset.JobAvailable{JobMessageBase: scaleset.JobMessageBase{RunnerRequestID:id, OwnerName:owner, RepositoryName:repo, EventName:event}}
	}
	m := &scaleset.RunnerScaleSetMessage{JobAvailableMessages: []*scaleset.JobAvailable{
		nil, job(0,"owner","sandbox","workflow_dispatch"),
		job(1,"other","sandbox","workflow_dispatch"),
		job(2,"owner","other","workflow_dispatch"),
		job(3,"owner","sandbox","pull_request"),
		job(4,"owner","sandbox","workflow_dispatch"),
		job(4,"owner","sandbox","workflow_dispatch"),
		job(5,"OWNER","Sandbox","workflow_dispatch"),
		job(6,"owner","sandbox","workflow_dispatch"),
	}}
	f := &fakeAcquire{result: []int64{5}}
	got, err := acquireAvailable(context.Background(), f,"owner","sandbox",2,m)
	if err != nil || !reflect.DeepEqual(f.calls,[][]int64{{4,5}}) || !reflect.DeepEqual(got,[]int64{5}) {
		t.Fatalf("partial acquisition or filtering failed: %v %v %v",f.calls,got,err)
	}
	f = &fakeAcquire{}
	if _, err := acquireAvailable(context.Background(),f,"owner","sandbox",0,m); err != nil || len(f.calls)!=0 { t.Fatal("zero capacity must not acquire") }
	if _, err := acquireAvailable(context.Background(),f,"owner","sandbox",1,nil); err != nil || len(f.calls)!=0 { t.Fatal("nil poll must not acquire") }
	for _, f := range []*fakeAcquire{
		{result: []int64{6}},
		{result: []int64{4,4}},
		{err: errors.New("fake-sensitive-body")},
	} {
		got, err := acquireAvailable(context.Background(),f,"owner","sandbox",2,m)
		if err == nil || got != nil || strings.Contains(err.Error(),"fake-sensitive-body") || len(f.calls)!=1 {
			t.Fatal("invalid/ambiguous acquisition must stop with sanitized error")
		}
	}
}
