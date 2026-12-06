package agentidentity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// Offline review contract only. No file opener, restore, listener startup,
// protected anchor backend or admission authority is provided.
var errIdentityBackup = errors.New("identity backup review denied")

const maxIdentityBackupBytes = 32 << 20

type identityBackupAnchor struct {
	deployment [32]byte
	revision uint64
	commitment [32]byte
}

type identityBackupManifest struct {
	deployment [32]byte
	revision uint64
	previous [32]byte
	stateDigest [32]byte
	backupDigest [32]byte
	backupSize uint64
	signature [ed25519.SignatureSize]byte
}

func (a identityBackupAnchor) valid() bool {
	return a.deployment != ([32]byte{}) && a.revision > 0 &&
		a.commitment != ([32]byte{})
}

// Fixed-width canonical encoding, independent of JSON field ordering or
// platform endianness. Every field is bound by the signature.
func (m identityBackupManifest) message() ([]byte, error) {
	if m.deployment == ([32]byte{}) || m.revision == 0 ||
		m.stateDigest == ([32]byte{}) || m.backupDigest == ([32]byte{}) ||
		m.backupSize == 0 || m.backupSize > maxIdentityBackupBytes ||
		(m.revision == 1) != (m.previous == ([32]byte{})) {
		return nil, errIdentityBackup
	}
	raw := append([]byte("cifleet-identity-backup-manifest-v1\x00"), m.deployment[:]...)
	raw = binary.BigEndian.AppendUint64(raw, m.revision)
	raw = append(raw, m.previous[:]...)
	raw = append(raw, m.stateDigest[:]...)
	raw = append(raw, m.backupDigest[:]...)
	raw = binary.BigEndian.AppendUint64(raw, m.backupSize)
	return raw, nil
}

func (m identityBackupManifest) commitment() ([32]byte, error) {
	raw, err := m.message()
	if err != nil { return [32]byte{}, err }
	bound := append([]byte("cifleet-identity-backup-anchor-v1\x00"), raw...)
	bound = append(bound, m.signature[:]...)
	return sha256.Sum256(bound), nil
}

// The key is a disposable fixture signer, separate from Agent and CA keys.
// The caller supplies a logical-state digest; this function does not inspect
// SQLite or establish that the bytes and state were captured consistently.
func signIdentityBackup(deployment [32]byte, revision uint64, previous, state [32]byte, backup []byte, key ed25519.PrivateKey) (identityBackupManifest, error) {
	if len(key) != ed25519.PrivateKeySize || len(backup) == 0 || len(backup) > maxIdentityBackupBytes {
		return identityBackupManifest{}, errIdentityBackup
	}
	m := identityBackupManifest{
		deployment: deployment, revision: revision, previous: previous,
		stateDigest: state, backupDigest: sha256.Sum256(backup), backupSize: uint64(len(backup)),
	}
	raw, err := m.message()
	if err != nil { return identityBackupManifest{}, err }
	copy(m.signature[:], ed25519.Sign(key, raw))
	return m, nil
}

func verifyIdentityBackupContent(m identityBackupManifest, backup []byte, observedState [32]byte, trustedKey ed25519.PublicKey) error {
	if len(trustedKey) != ed25519.PublicKeySize || len(backup) == 0 ||
		len(backup) > maxIdentityBackupBytes || uint64(len(backup)) != m.backupSize ||
		observedState != m.stateDigest || sha256.Sum256(backup) != m.backupDigest {
		return errIdentityBackup
	}
	raw, err := m.message()
	if err != nil || !ed25519.Verify(trustedKey, raw, m.signature[:]) {
		return errIdentityBackup
	}
	return nil
}

// A valid signature alone is insufficient: an old, correctly signed backup
// is still unsafe. Require the exact independently trusted current anchor.
// Never derive that anchor from the backup under review.
func reviewIdentityBackup(anchor identityBackupAnchor, m identityBackupManifest, backup []byte, observedState [32]byte, trustedKey ed25519.PublicKey) error {
	if !anchor.valid() || m.deployment != anchor.deployment || m.revision != anchor.revision {
		return errIdentityBackup
	}
	if err := verifyIdentityBackupContent(m, backup, observedState, trustedKey); err != nil { return err }
	digest, err := m.commitment()
	if err != nil || digest != anchor.commitment { return errIdentityBackup }
	return nil
}

// Review a single successor for an eventual protected compare-and-swap.
// This returns a candidate only, not an updated anchor or restore permit.
// The caller must prove state monotonicity separately; a valid signature
// does not prove that a revoked identity or old sequence cannot reappear.
func reviewIdentityBackupSuccessor(anchor identityBackupAnchor, m identityBackupManifest, backup []byte, observedState [32]byte, trustedKey ed25519.PublicKey) (identityBackupAnchor, error) {
	if !anchor.valid() || anchor.revision == ^uint64(0) ||
		m.deployment != anchor.deployment || m.revision != anchor.revision+1 ||
		m.previous != anchor.commitment {
		return identityBackupAnchor{}, errIdentityBackup
	}
	if err := verifyIdentityBackupContent(m, backup, observedState, trustedKey); err != nil { return identityBackupAnchor{}, err }
	digest, err := m.commitment()
	if err != nil { return identityBackupAnchor{}, errIdentityBackup }
	return identityBackupAnchor{deployment: m.deployment, revision: m.revision, commitment: digest}, nil
}
