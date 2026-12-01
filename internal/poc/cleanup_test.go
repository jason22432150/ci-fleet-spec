package poc

import (
	"testing"
	"time"
)

func TestReviewCleanup(t *testing.T) {
	now:=time.Now()
	busy,idle:=true,false
	record:=CleanupRecord{RepoID:1,RunnerID:2,ScaleSetID:3,RunnerName:"fleet-p00-test",OwnerID:"owned-instance",LaunchFenced:true,ProcessExited:true,TerminalObserved:true}
	observation:=CleanupObservation{RepoID:1,RunnerID:2,ScaleSetID:3,RunnerName:"fleet-p00-test",OwnerID:"owned-instance",Status:"offline",Busy:&idle,ObservedAt:now}
	for _,tc:=range []struct{name string; change func(*CleanupRecord,*CleanupObservation); want CleanupDecision}{
		{"candidate",func(*CleanupRecord,*CleanupObservation){},ReviewCandidate},
		{"busy",func(_ *CleanupRecord,o *CleanupObservation){o.Busy=&busy},Retain},
		{"online",func(_ *CleanupRecord,o *CleanupObservation){o.Status="online"},Retain},
		{"unknown busy",func(_ *CleanupRecord,o *CleanupObservation){o.Busy=nil},Quarantine},
		{"unknown status",func(_ *CleanupRecord,o *CleanupObservation){o.Status=""},Quarantine},
		{"foreign id",func(_ *CleanupRecord,o *CleanupObservation){o.RunnerID++},Quarantine},
		{"foreign owner",func(_ *CleanupRecord,o *CleanupObservation){o.OwnerID="foreign"},Quarantine},
		{"foreign repo",func(_ *CleanupRecord,o *CleanupObservation){o.RepoID++},Quarantine},
		{"foreign pool",func(_ *CleanupRecord,o *CleanupObservation){o.ScaleSetID++},Quarantine},
		{"stale",func(_ *CleanupRecord,o *CleanupObservation){o.ObservedAt=now.Add(-time.Minute)},Quarantine},
		{"future",func(_ *CleanupRecord,o *CleanupObservation){o.ObservedAt=now.Add(time.Second)},Quarantine},
		{"not fenced",func(r *CleanupRecord,_ *CleanupObservation){r.LaunchFenced=false},Quarantine},
		{"process unknown",func(r *CleanupRecord,_ *CleanupObservation){r.ProcessExited=false},Quarantine},
		{"job unknown",func(r *CleanupRecord,_ *CleanupObservation){r.TerminalObserved=false},Quarantine},
	}{
		t.Run(tc.name,func(t *testing.T){r,o:=record,observation;tc.change(&r,&o);if got:=ReviewCleanup(r,o,now);got!=tc.want{t.Fatalf("got %s want %s",got,tc.want)}})
	}
}
