package agentidentity

import (
	"crypto/ed25519"
	"encoding/binary"
)

// witnessFinalizeProof is a Controller assertion, not remote attestation of
// local storage. The signed manifest binds the claimed readback digest, size
// and logical state. The Controller must independently capture and verify
// actual durable bytes before signing; Witness cannot observe that disk.
type witnessFinalizeProof struct {
	manifest identityBackupManifest
	signature [ed25519.SignatureSize]byte
}

func witnessFinalizeMessage(witnessID [32]byte, pending identityAnchorRecord, operationID [32]byte, m identityBackupManifest) ([]byte, error) {
	stable := identityAnchorRecord{current: pending.pending}
	if witnessID == ([32]byte{}) || operationID == ([32]byte{}) ||
		!validAnchorFinalizeTransition(pending, stable) ||
		stable.current.revision > uint64(maxIdentityStoreInt64) ||
		!validAnchorStageTransition(identityAnchorRecord{current: pending.current}, pending, m) {
		return nil, ErrWitnessStore
	}
	raw := append([]byte("cifleet-witness-finalize-assertion-v1\x00"), witnessID[:]...)
	raw = append(raw, pending.current.deployment[:]...)
	raw = append(raw, operationID[:]...)
	raw = binary.BigEndian.AppendUint64(raw, pending.current.revision)
	raw = append(raw, pending.current.commitment[:]...)
	raw = binary.BigEndian.AppendUint64(raw, pending.pending.revision)
	raw = append(raw, pending.pending.commitment[:]...)
	raw = append(raw, m.backupDigest[:]...)
	raw = append(raw, m.stateDigest[:]...)
	raw = binary.BigEndian.AppendUint64(raw, m.backupSize)
	return raw, nil
}

// Only the Controller side may use its private key. Observed bytes/state must
// originate from an independent readback of the committed local database.
// This helper checks the supplied evidence, not its storage provenance.
func signWitnessFinalizeProof(witnessID [32]byte, pending identityAnchorRecord, operationID [32]byte, m identityBackupManifest, backup []byte, observedState [32]byte, key ed25519.PrivateKey) (witnessFinalizeProof, error) {
	if len(key) != ed25519.PrivateKeySize {
		return witnessFinalizeProof{}, ErrWitnessStore
	}
	if verifyIdentityBackupContent(m, backup, observedState, key.Public().(ed25519.PublicKey)) != nil {
		return witnessFinalizeProof{}, ErrWitnessStore
	}
	raw, err := witnessFinalizeMessage(witnessID, pending, operationID, m)
	if err != nil {
		return witnessFinalizeProof{}, err
	}
	p := witnessFinalizeProof{manifest: m}
	copy(p.signature[:], ed25519.Sign(key, raw))
	return p, nil
}

func verifyWitnessFinalizeProof(witnessID [32]byte, pending identityAnchorRecord, operationID [32]byte, proof witnessFinalizeProof, key ed25519.PublicKey) error {
	if len(key) != ed25519.PublicKeySize {
		return ErrWitnessStore
	}
	manifestMessage, err := proof.manifest.message()
	if err != nil || !ed25519.Verify(key, manifestMessage, proof.manifest.signature[:]) {
		return ErrWitnessStore
	}
	raw, err := witnessFinalizeMessage(witnessID, pending, operationID, proof.manifest)
	if err != nil || !ed25519.Verify(key, raw, proof.signature[:]) {
		return ErrWitnessStore
	}
	return nil
}
