package agentidentity

import (
	"context"
	"crypto/sha256"
	"sync"
	"testing"
)

type memoryIdentityAnchor struct {
	mu sync.Mutex
	record identityAnchorRecord
	calls int
	failAt int
	after bool
}

func (a *memoryIdentityAnchor) read(ctx context.Context) (identityAnchorRecord, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ctx == nil || ctx.Err() != nil {
		return identityAnchorRecord{}, errIdentityBackup
	}
	return a.record, nil
}

func (a *memoryIdentityAnchor) stage(ctx context.Context, old, next identityAnchorRecord, manifest identityBackupManifest) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	if ctx == nil || ctx.Err() != nil || a.record != old ||
		!validAnchorStageTransition(old, next, manifest) ||
		(a.calls == a.failAt && !a.after) {
		return errIdentityBackup
	}
	a.record = next
	if a.calls == a.failAt {
		return errIdentityBackup
	}
	return nil
}

func (a *memoryIdentityAnchor) finalize(ctx context.Context, pending, stable identityAnchorRecord) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	if ctx == nil || ctx.Err() != nil || a.record != pending ||
		!validAnchorFinalizeTransition(pending, stable) ||
		(a.calls == a.failAt && !a.after) {
		return errIdentityBackup
	}
	a.record = stable
	if a.calls == a.failAt {
		return errIdentityBackup
	}
	return nil
}

// Retained for the isolated linearizable-CAS contention fixture.
func (a *memoryIdentityAnchor) compareAndSwap(ctx context.Context, old, next identityAnchorRecord) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	if ctx == nil || ctx.Err() != nil || a.record != old ||
		(a.calls == a.failAt && !a.after) {
		return errIdentityBackup
	}
	a.record = next
	if a.calls == a.failAt {
		return errIdentityBackup
	}
	return nil
}

type memoryIdentityBackup struct {
	data identityBackupFixtureData
	calls int
	fail bool
	after bool
	corruptReadback bool
}

func (d *memoryIdentityBackup) read(ctx context.Context) (identityBackupFixtureData, error) {
	if ctx == nil || ctx.Err() != nil {
		return identityBackupFixtureData{}, errIdentityBackup
	}
	v := d.data
	if d.corruptReadback && d.calls > 0 {
		v.bytes = []byte("incorrect readback")
	}
	return v, nil
}

func (d *memoryIdentityBackup) commit(ctx context.Context, old, next identityBackupFixtureData) error {
	d.calls++
	if ctx == nil || ctx.Err() != nil || d.data.manifest != old.manifest ||
		(d.fail && !d.after) {
		return errIdentityBackup
	}
	d.data = next
	if d.fail {
		return errIdentityBackup
	}
	return nil
}

func TestIdentityAnchorCommitOrdering(t *testing.T) {
	ctx := context.Background()
	pub, priv := pairingKeys(t)
	agent, _ := pairingKeys(t)
	fp, err := fingerprint(agent)
	if err != nil {
		t.Fatal(err)
	}
	deployment := sha256.Sum256([]byte("fixture deployment"))
	before := identityStateSnapshot{{binding: Binding{AgentID: "agent-a", HostID: "host-a", KeyFingerprint: fp}, revision: 1, generation: 1, sequence: 5}}
	after := append(identityStateSnapshot(nil), before...)
	after[0].binding.Revoked = true
	after[0].revision = 2
	after[0].generation = 2
	makeData := func(rev uint64, prev [32]byte, state identityStateSnapshot, content string) identityBackupFixtureData {
		t.Helper()
		d, err := state.digest()
		if err != nil {
			t.Fatal(err)
		}
		raw := []byte(content)
		m, err := signIdentityBackup(deployment, rev, prev, d, raw, priv)
		if err != nil {
			t.Fatal(err)
		}
		return identityBackupFixtureData{manifest: m, bytes: raw, state: state}
	}
	old := makeData(1, [32]byte{}, before, "old snapshot")
	c, err := old.manifest.commitment()
	if err != nil {
		t.Fatal(err)
	}
	initial := identityAnchorRecord{current: identityBackupAnchor{deployment: deployment, revision: 1, commitment: c}}
	next := makeData(2, c, after, "new snapshot")
	for _, tc := range []struct {
		name string
		failAt int
		after bool
		failDB bool
		afterDB bool
		badReadback bool
		wantWrites int
		wantRevision uint64
		wantPending bool
		wantSuccess bool
	}{
		{name: "success", wantWrites: 1, wantRevision: 2, wantSuccess: true},
		{name: "intent rejected", failAt: 1, wantRevision: 1},
		{name: "intent acknowledgement lost", failAt: 1, after: true, wantRevision: 1, wantPending: true},
		{name: "database write rejected", failDB: true, wantWrites: 1, wantRevision: 1, wantPending: true},
		{name: "database acknowledgement lost", failDB: true, afterDB: true, wantWrites: 1, wantRevision: 1, wantPending: true},
		{name: "wrong database readback", badReadback: true, wantWrites: 1, wantRevision: 1, wantPending: true},
		{name: "final anchor rejected", failAt: 2, wantWrites: 1, wantRevision: 1, wantPending: true},
		{name: "final anchor acknowledgement lost", failAt: 2, after: true, wantWrites: 1, wantRevision: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &memoryIdentityAnchor{record: initial, failAt: tc.failAt, after: tc.after}
			db := &memoryIdentityBackup{data: old, fail: tc.failDB, after: tc.afterDB, corruptReadback: tc.badReadback}
			if err := inspectIdentityAnchor(ctx, a, db, pub); err != nil {
				t.Fatal(err)
			}
			err := advanceIdentityAnchor(ctx, a, db, next, pub)
			if (err == nil) != tc.wantSuccess || db.calls != tc.wantWrites ||
				a.record.current.revision != tc.wantRevision ||
				(a.record.pending != (identityBackupAnchor{})) != tc.wantPending {
				t.Fatal("unexpected outcome", err, db.calls, a.record)
			}
			if tc.wantPending {
				if err := inspectIdentityAnchor(ctx, a, db, pub); err != errIdentityBackup {
					t.Fatal("pending accepted", err)
				}
				calls := a.calls
				if err := advanceIdentityAnchor(ctx, a, db, next, pub); err != errIdentityBackup || a.calls != calls {
					t.Fatal("pending automatically retried")
				}
			} else if err := inspectIdentityAnchor(ctx, a, db, pub); err != nil {
				t.Fatal("stable state review", err)
			}
			db.data = old
			db.corruptReadback = false
			if tc.wantPending || tc.wantRevision == 2 {
				if err := inspectIdentityAnchor(ctx, a, db, pub); err != errIdentityBackup {
					t.Fatal("rollback accepted", err)
				}
			}
		})
	}
	a := &memoryIdentityAnchor{record: initial}
	db := &memoryIdentityBackup{data: old}
	invalid := next
	invalid.state = before
	if err := advanceIdentityAnchor(ctx, a, db, invalid, pub); err != errIdentityBackup || a.calls != 0 || db.calls != 0 {
		t.Fatal("invalid candidate mutated stores")
	}
	if err := advanceIdentityAnchor(ctx, a, db, next, pub); err != nil {
		t.Fatal(err)
	}
	rollback := makeData(3, a.record.current.commitment, before, "rollback")
	calls := a.calls
	if err := advanceIdentityAnchor(ctx, a, db, rollback, pub); err != errIdentityBackup || a.calls != calls || db.calls != 1 {
		t.Fatal("signed rollback mutated stores")
	}
}

func TestIdentityAnchorCASContention(t *testing.T) {
	initial := identityAnchorRecord{current: identityBackupAnchor{deployment: sha256.Sum256([]byte("deployment")), revision: 1, commitment: sha256.Sum256([]byte("first"))}}
	a := &memoryIdentityAnchor{record: initial}
	const workers = 16
	results := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		candidate := initial
		candidate.pending = identityBackupAnchor{deployment: initial.current.deployment, revision: 2, commitment: sha256.Sum256([]byte{byte(i + 1)})}
		wg.Add(1)
		go func(next identityAnchorRecord) {
			defer wg.Done()
			results <- a.compareAndSwap(context.Background(), initial, next)
		}(candidate)
	}
	wg.Wait()
	close(results)
	n := 0
	for err := range results {
		if err == nil {
			n++
		}
	}
	if n != 1 || a.record.stable() {
		t.Fatal("CAS winners", n)
	}
}
