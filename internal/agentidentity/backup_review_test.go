package agentidentity

import (
	"crypto/sha256"
	"testing"
)

func TestIdentityBackupAnchorReview(t *testing.T) {
	pub, priv := pairingKeys(t)
	otherPub, _ := pairingKeys(t)
	deployment := sha256.Sum256([]byte("fixture-controller"))
	state1 := sha256.Sum256([]byte("synthetic state before revoke"))
	state2 := sha256.Sum256([]byte("synthetic state after revoke"))
	oldBytes, newBytes := []byte("fixture snapshot 1"), []byte("fixture snapshot 2")
	old, err := signIdentityBackup(deployment, 1, [32]byte{}, state1, oldBytes, priv)
	if err != nil { t.Fatal(err) }
	digest, err := old.commitment()
	if err != nil { t.Fatal(err) }
	// Simulate a separately provisioned trusted anchor; no OS persistence.
	first := identityBackupAnchor{deployment: deployment, revision: 1, commitment: digest}
	if err := reviewIdentityBackup(first, old, oldBytes, state1, pub); err != nil { t.Fatal(err) }
	next, err := signIdentityBackup(deployment, 2, first.commitment, state2, newBytes, priv)
	if err != nil { t.Fatal(err) }
	current, err := reviewIdentityBackupSuccessor(first, next, newBytes, state2, pub)
	if err != nil || current.revision != 2 || current.commitment == first.commitment { t.Fatal("successor review", err) }
	if err := reviewIdentityBackup(current, next, newBytes, state2, pub); err != nil { t.Fatal(err) }
	if err := reviewIdentityBackup(current, old, oldBytes, state1, pub); err != errIdentityBackup { t.Fatal("signed rollback accepted", err) }
	if err := reviewIdentityBackup(first, next, newBytes, state2, pub); err != errIdentityBackup { t.Fatal("unanchored successor accepted", err) }
	forkBytes := []byte("different signed snapshot at same revision")
	fork, err := signIdentityBackup(deployment, 2, first.commitment, state2, forkBytes, priv)
	if err != nil { t.Fatal(err) }
	if err := reviewIdentityBackup(current, fork, forkBytes, state2, pub); err != errIdentityBackup { t.Fatal("same-revision fork accepted", err) }
	t.Run("invalid content", func(t *testing.T) {
		if reviewIdentityBackup(current, next, oldBytes, state2, pub) != errIdentityBackup { t.Fatal("wrong bytes") }
		if reviewIdentityBackup(current, next, newBytes[:len(newBytes)-1], state2, pub) != errIdentityBackup { t.Fatal("truncated bytes") }
		if reviewIdentityBackup(current, next, newBytes, state1, pub) != errIdentityBackup { t.Fatal("wrong state digest") }
		if reviewIdentityBackup(current, next, newBytes, state2, otherPub) != errIdentityBackup { t.Fatal("wrong signer") }
		if reviewIdentityBackup(current, next, newBytes, state2, nil) != errIdentityBackup { t.Fatal("missing signer") }
		if reviewIdentityBackup(identityBackupAnchor{}, next, newBytes, state2, pub) != errIdentityBackup { t.Fatal("missing anchor") }
		tampered := next; tampered.signature[0] ^= 1
		if reviewIdentityBackup(current, tampered, newBytes, state2, pub) != errIdentityBackup { t.Fatal("tampered signature") }
		tampered = next; tampered.previous[0] ^= 1
		if reviewIdentityBackup(current, tampered, newBytes, state2, pub) != errIdentityBackup { t.Fatal("tampered predecessor") }
		tampered = next; tampered.deployment[0] ^= 1
		if reviewIdentityBackup(current, tampered, newBytes, state2, pub) != errIdentityBackup { t.Fatal("different deployment") }
	})
	t.Run("invalid successor", func(t *testing.T) {
		gap, err := signIdentityBackup(deployment, 4, current.commitment, state2, newBytes, priv)
		if err != nil { t.Fatal(err) }
		if got, err := reviewIdentityBackupSuccessor(current, gap, newBytes, state2, pub); got != (identityBackupAnchor{}) || err != errIdentityBackup { t.Fatal("revision gap", err) }
		wrong, err := signIdentityBackup(deployment, 3, first.commitment, state2, newBytes, priv)
		if err != nil { t.Fatal(err) }
		if got, err := reviewIdentityBackupSuccessor(current, wrong, newBytes, state2, pub); got != (identityBackupAnchor{}) || err != errIdentityBackup { t.Fatal("wrong predecessor", err) }
		overflow := current; overflow.revision = ^uint64(0)
		if got, err := reviewIdentityBackupSuccessor(overflow, next, newBytes, state2, pub); got != (identityBackupAnchor{}) || err != errIdentityBackup { t.Fatal("revision overflow", err) }
		if got, err := reviewIdentityBackupSuccessor(current, next, newBytes, state2, pub); got != (identityBackupAnchor{}) || err != errIdentityBackup { t.Fatal("replay successor", err) }
	})
}

func TestIdentityBackupManifestBounds(t *testing.T) {
	_, priv := pairingKeys(t)
	deployment := sha256.Sum256([]byte("controller"))
	state := sha256.Sum256([]byte("state"))
	backup := []byte("fixture")
	for _, tc := range []struct{
		name string
		deployment [32]byte
		revision uint64
		previous, state [32]byte
		backup []byte
	}{
		{"missing deployment", [32]byte{}, 1, [32]byte{}, state, backup},
		{"zero revision", deployment, 0, [32]byte{}, state, backup},
		{"initial predecessor", deployment, 1, state, state, backup},
		{"missing predecessor", deployment, 2, [32]byte{}, state, backup},
		{"missing state", deployment, 1, [32]byte{}, [32]byte{}, backup},
		{"empty backup", deployment, 1, [32]byte{}, state, nil},
		{"oversized backup", deployment, 1, [32]byte{}, state, make([]byte, maxIdentityBackupBytes+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := signIdentityBackup(tc.deployment, tc.revision, tc.previous, tc.state, tc.backup, priv)
			if got != (identityBackupManifest{}) || err != errIdentityBackup { t.Fatal("invalid manifest accepted", err) }
		})
	}
	if _, err := signIdentityBackup(deployment, 1, [32]byte{}, state, backup, nil); err != errIdentityBackup { t.Fatal("missing signing key") }
}
