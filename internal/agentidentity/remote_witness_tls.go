package agentidentity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

type witnessTLSPrincipal struct {
	deploymentID              [32]byte
	controllerID               [32]byte
	certificateSHA256          [32]byte
	certificateEd25519Key      [ed25519.PublicKeySize]byte
	hasEd25519CertificateKey  bool
	uriSAN                     string
}

func validWitnessTrustDomain(host string) bool {
	if len(host) < 3 || len(host) > 253 || host != strings.ToLower(host) || strings.HasSuffix(host, ".") {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' {
				return false
			}
		}
	}
	return true
}

// witnessControllerURI is the one canonical SPIFFE-style URI SAN form accepted
// by the Witness. The exact resulting string is operator-signed and persisted.
func witnessControllerURI(trustDomain string, deployment, controller [32]byte) (string, error) {
	if !validWitnessTrustDomain(trustDomain) || deployment == ([32]byte{}) || controller == ([32]byte{}) {
		return "", ErrWitnessStore
	}
	return "spiffe://" + trustDomain + "/deployments/" + hex.EncodeToString(deployment[:]) +
		"/controllers/" + hex.EncodeToString(controller[:]), nil
}

func parseWitnessControllerURI(raw string) ([32]byte, [32]byte, error) {
	var deployment, controller [32]byte
	if len(raw) == 0 || len(raw) > 512 || !utf8.ValidString(raw) {
		return deployment, controller, ErrWitnessStore
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "spiffe" || u.Opaque != "" || u.User != nil ||
		u.Host == "" || u.Host != u.Hostname() || !validWitnessTrustDomain(u.Host) ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" ||
		u.RawPath != "" || u.String() != raw {
		return deployment, controller, ErrWitnessStore
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) != 4 || parts[0] != "deployments" || parts[2] != "controllers" {
		return deployment, controller, ErrWitnessStore
	}
	deploymentRaw, err := hex.DecodeString(parts[1])
	if err != nil || len(deploymentRaw) != len(deployment) || hex.EncodeToString(deploymentRaw) != parts[1] {
		return deployment, controller, ErrWitnessStore
	}
	controllerRaw, err := hex.DecodeString(parts[3])
	if err != nil || len(controllerRaw) != len(controller) || hex.EncodeToString(controllerRaw) != parts[3] {
		return deployment, controller, ErrWitnessStore
	}
	copy(deployment[:], deploymentRaw)
	copy(controller[:], controllerRaw)
	if deployment == ([32]byte{}) || controller == ([32]byte{}) {
		return [32]byte{}, [32]byte{}, ErrWitnessStore
	}
	return deployment, controller, nil
}

func validWitnessControllerURI(uri string, deployment, controller [32]byte) bool {
	gotDeployment, gotController, err := parseWitnessControllerURI(uri)
	return err == nil && gotDeployment == deployment && gotController == controller
}

// witnessTLSPrincipalFromConn accepts only a live server-side TLS connection
// whose peer certificate was verified by the TLS server. Do not accept a
// ConnectionState supplied in a request payload or cached outside the handler.
func witnessTLSPrincipalFromConn(conn *tls.Conn) (witnessTLSPrincipal, error) {
	fail := func() (witnessTLSPrincipal, error) { return witnessTLSPrincipal{}, ErrWitnessStore }
	if conn == nil {
		return fail()
	}
	state := conn.ConnectionState()
	if !state.HandshakeComplete || state.Version != tls.VersionTLS13 || state.DidResume ||
		len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return fail()
	}
	leaf := state.PeerCertificates[0]
	now := time.Now()
	if leaf == nil || len(leaf.Raw) == 0 || leaf.IsCA || !leaf.BasicConstraintsValid ||
		now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		len(leaf.URIs) != 1 || len(leaf.DNSNames) != 0 ||
		len(leaf.EmailAddresses) != 0 || len(leaf.IPAddresses) != 0 {
		return fail()
	}
	verifiedLeaf := false
	for _, chain := range state.VerifiedChains {
		if len(chain) > 0 && chain[0] != nil && bytes.Equal(chain[0].Raw, leaf.Raw) {
			verifiedLeaf = true
			break
		}
	}
	if !verifiedLeaf {
		return fail()
	}
	uriSAN := leaf.URIs[0].String()
	deployment, controller, err := parseWitnessControllerURI(uriSAN)
	if err != nil {
		return fail()
	}
	principal := witnessTLSPrincipal{
		deploymentID:      deployment,
		controllerID:      controller,
		certificateSHA256: sha256.Sum256(leaf.Raw),
		uriSAN:            uriSAN,
	}
	if certificateKey, ok := leaf.PublicKey.(ed25519.PublicKey); ok {
		if len(certificateKey) != ed25519.PublicKeySize {
			return fail()
		}
		copy(principal.certificateEd25519Key[:], certificateKey)
		principal.hasEd25519CertificateKey = true
	}
	return principal, nil
}

// authorizeControllerTx is called as the first SQL operation in the same
// write transaction that changes the anchor. The no-op ACL-row update obtains
// SQLite's writer reservation, serializing this authorization with REGISTER
// and REVOKE. A revoked Controller therefore cannot race a later Stage/Finalize.
func (s *SQLiteRemoteWitnessStore) authorizeControllerTx(
	ctx context.Context,
	tx *sql.Tx,
	principal witnessTLSPrincipal,
	permission uint32,
) (witnessControllerAuthorization, error) {
	fail := func() (witnessControllerAuthorization, error) {
		return witnessControllerAuthorization{}, ErrWitnessStore
	}
	if s == nil || s.db == nil || tx == nil || ctx == nil || ctx.Err() != nil ||
		principal.deploymentID == ([32]byte{}) || principal.controllerID == ([32]byte{}) ||
		principal.certificateSHA256 == ([32]byte{}) ||
		!validWitnessControllerURI(principal.uriSAN, principal.deploymentID, principal.controllerID) ||
		permission == 0 || permission&^witnessControllerPermissionAll != 0 {
		return fail()
	}

	lock, err := tx.ExecContext(ctx,
		`UPDATE remote_witness_acl_state_v1 SET revision=revision WHERE deployment_id=?`,
		principal.deploymentID[:])
	if err != nil {
		return fail()
	}
	locked, err := lock.RowsAffected()
	if err != nil || locked != 1 {
		return fail()
	}

	var out witnessControllerAuthorization
	var uri, state string
	var certificate, signing []byte
	var permissions, revision, aclRevision int64
	err = tx.QueryRowContext(ctx, `SELECT c.controller_uri_san,c.certificate_sha256,c.signing_key,
		c.permissions,c.state,c.revision,remote_witness_acl_state_v1.revision
		FROM remote_witness_controller_v1 c
		JOIN remote_witness_acl_state_v1 ON remote_witness_acl_state_v1.deployment_id=c.deployment_id
		WHERE c.deployment_id=? AND c.controller_id=? AND c.controller_uri_san=?
		AND c.certificate_sha256=? AND c.state='ACTIVE'
		AND (c.permissions & ?) = ?
		AND (`+witnessACLStateConsistent+`)
		AND c.revision<=remote_witness_acl_state_v1.revision
		AND EXISTS(SELECT 1 FROM remote_witness_anchor_v1
			WHERE remote_witness_anchor_v1.deployment_id=c.deployment_id AND (`+witnessAnchorConsistent+`))`,
		principal.deploymentID[:], principal.controllerID[:], principal.uriSAN,
		principal.certificateSHA256[:], int64(permission), int64(permission)).
		Scan(&uri, &certificate, &signing, &permissions, &state, &revision, &aclRevision)
	if err != nil || uri != principal.uriSAN ||
		!validWitnessControllerURI(uri, principal.deploymentID, principal.controllerID) ||
		!bytes.Equal(certificate, principal.certificateSHA256[:]) ||
		len(signing) != ed25519.PublicKeySize ||
		(principal.hasEd25519CertificateKey &&
			(bytes.Equal(principal.certificateEd25519Key[:], signing) ||
				bytes.Equal(principal.certificateEd25519Key[:], s.controllerKey))) ||
		permissions <= 0 ||
		permissions > int64(witnessControllerPermissionAll) ||
		uint32(permissions)&permission != permission ||
		state != "ACTIVE" || revision <= 0 || aclRevision < revision {
		return fail()
	}
	copy(out.deploymentID[:], principal.deploymentID[:])
	copy(out.controllerID[:], principal.controllerID[:])
	out.controllerURI = uri
	copy(out.certificateSHA256[:], certificate)
	copy(out.signingKey[:], signing)
	out.permissions = uint32(permissions)
	out.state = state
	out.revision = uint64(revision)
	out.aclRevision = uint64(aclRevision)
	if len(s.controllerKey) != ed25519.PublicKeySize || bytes.Equal(out.signingKey[:], s.controllerKey) {
		return fail()
	}
	return out, nil
}

