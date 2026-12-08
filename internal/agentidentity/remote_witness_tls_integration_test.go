//go:build sqliteintegration && cgo

package agentidentity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net"
	"net/url"
	"path/filepath"
	"testing"
	"time"
)

func issueWitnessControllerCertificate(t *testing.T, authority *fixtureAuthority, uri string, now time.Time) (tls.Certificate, [32]byte) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("generate TLS key", err)
	}
	return issueWitnessControllerCertificateWithKey(t, authority, uri, now, private)
}

func issueWitnessControllerCertificateWithKey(t *testing.T, authority *fixtureAuthority, uri string, now time.Time, private ed25519.PrivateKey) (tls.Certificate, [32]byte) {
	t.Helper()
	if authority == nil || authority.root == nil || len(authority.key) != ed25519.PrivateKeySize ||
		len(private) != ed25519.PrivateKeySize || now.IsZero() {
		t.Fatal("invalid fixture authority or TLS key")
	}
	parsedURI, err := url.Parse(uri)
	deployment, controller, parseErr := parseWitnessControllerURI(uri)
	if err != nil || parseErr != nil || !validWitnessControllerURI(uri, deployment, controller) {
		t.Fatal("invalid Controller URI SAN", err, parseErr)
	}
	public := private.Public().(ed25519.PublicKey)
	serial, err := fixtureSerial()
	if err != nil {
		t.Fatal("generate certificate serial", err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{CommonName: "CI Fleet fixture Controller"},
		NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(20 * time.Minute),
		BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs: []*url.URL{parsedURI},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, authority.root, public, authority.key)
	if err != nil {
		t.Fatal("issue Controller certificate", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal("parse Controller certificate", err)
	}
	certificate := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey: private,
		Leaf: leaf,
	}
	return certificate, sha256.Sum256(leaf.Raw)
}

// newWitnessTLSFixture performs a real TLS 1.3 mutual-authentication handshake
// over net.Pipe. The returned server connection is kept open for each request.
func newWitnessTLSFixture(t *testing.T, authority *fixtureAuthority, uri string, now time.Time) (*tls.Conn, *tls.Conn, [32]byte) {
	t.Helper()
	certificate, certificateHash := issueWitnessControllerCertificate(t, authority, uri, now)
	return establishWitnessTLSFixture(t, authority, certificate, certificateHash, now)
}

func newWitnessTLSFixtureWithPrivateKey(t *testing.T, authority *fixtureAuthority, uri string, now time.Time, private ed25519.PrivateKey) (*tls.Conn, *tls.Conn, [32]byte) {
	t.Helper()
	certificate, certificateHash := issueWitnessControllerCertificateWithKey(t, authority, uri, now, private)
	return establishWitnessTLSFixture(t, authority, certificate, certificateHash, now)
}

func establishWitnessTLSFixture(t *testing.T, authority *fixtureAuthority, clientCertificate tls.Certificate, certificateHash [32]byte, now time.Time) (*tls.Conn, *tls.Conn, [32]byte) {
	t.Helper()
	if authority == nil || authority.root == nil {
		t.Fatal("missing fixture authority")
	}
	serverBase, pin, err := authority.serverTLS(now)
	if err != nil {
		t.Fatal("create Witness server certificate", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(authority.root)
	serverConfig := serverBase.Clone()
	serverConfig.MinVersion = tls.VersionTLS13
	serverConfig.ClientAuth = tls.RequireAndVerifyClientCert
	serverConfig.ClientCAs = roots
	serverConfig.SessionTicketsDisabled = true

	clientConfig, err := fixtureClientTLS(authority.root.Raw, pin)
	if err != nil {
		t.Fatal("create Controller TLS config", err)
	}
	clientConfig.Certificates = []tls.Certificate{clientCertificate}

	left, right := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	if err := left.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := right.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	serverConn := tls.Server(left, serverConfig)
	clientConn := tls.Client(right, clientConfig)
	serverResult := make(chan error, 1)
	go func() { serverResult <- serverConn.Handshake() }()
	clientErr := clientConn.Handshake()
	if clientErr != nil {
		_ = right.Close()
	}
	serverErr := <-serverResult
	if clientErr != nil || serverErr != nil {
		_ = left.Close()
		_ = right.Close()
		t.Fatalf("mutual TLS handshake failed: client=%v server=%v", clientErr, serverErr)
	}
	state := serverConn.ConnectionState()
	if !state.HandshakeComplete || state.Version != tls.VersionTLS13 ||
		state.DidResume || len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		_ = left.Close()
		_ = right.Close()
		t.Fatal("server did not receive a verified, full TLS 1.3 client handshake")
	}
	t.Cleanup(func() {
		_ = serverConn.Close()
		_ = clientConn.Close()
	})
	return serverConn, clientConn, certificateHash
}

func TestSQLiteIdentityRemoteWitnessAuthenticatedTransition(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db := openSQLiteIdentityIntegrationFixture(t, filepath.Join(t.TempDir(), "authenticated-witness.db"))
	adminPublic, adminPrivate := pairingKeys(t)
	controllerPublic, controllerPrivate := pairingKeys(t)
	witnessPublic, witnessPrivate := pairingKeys(t)
	witnessID := sha256.Sum256([]byte("authenticated-witness"))
	deployment := sha256.Sum256([]byte("authenticated-deployment"))
	controllerID := sha256.Sum256([]byte("authenticated-controller"))
	store, err := InitSQLiteRemoteWitnessStore(ctx, db, witnessID, adminPublic)
	if err != nil {
		t.Fatal(err)
	}
	first := identityBackupAnchor{deployment: deployment, revision: 1, commitment: sha256.Sum256([]byte("authenticated-initial"))}
	if err = store.Provision(ctx, first); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	authority, err := newFixtureAuthority(now)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := witnessControllerURI("witness.fixture.invalid", deployment, controllerID)
	if err != nil {
		t.Fatal(err)
	}
	serverConn, clientConn, certificateHash := newWitnessTLSFixture(t, authority, uri, now)
	if _, err = witnessTLSPrincipalFromConn(clientConn); !errors.Is(err, ErrWitnessStore) {
		t.Fatal("client-side TLS connection was accepted as a server-side peer", err)
	}
	principal, err := witnessTLSPrincipalFromConn(serverConn)
	if err != nil || principal.deploymentID != deployment || principal.controllerID != controllerID ||
		principal.uriSAN != uri || principal.certificateSHA256 != certificateHash {
		t.Fatal("verified TLS principal mismatch", principal, err)
	}

	register := makeWitnessACLRequest(t, witnessID, deployment, controllerID, certificateHash,
		controllerPublic, witnessControllerRegister, 0, sha256.Sum256([]byte("authenticated-register")),
		witnessControllerPermissionAll, adminPrivate)
	if err = store.ApplyControllerAuthorization(ctx, register); err != nil {
		t.Fatal("register authenticated Controller", err)
	}

	stateDigest := sha256.Sum256([]byte("authenticated-state"))
	backup := []byte("authenticated snapshot bytes")
	manifest, err := signIdentityBackup(deployment, 2, first.commitment, stateDigest, backup, controllerPrivate)
	if err != nil {
		t.Fatal(err)
	}
	commitment, err := manifest.commitment()
	if err != nil {
		t.Fatal(err)
	}
	pending := identityAnchorRecord{current: first, pending: identityBackupAnchor{
		deployment: deployment, revision: 2, commitment: commitment,
	}}
	operationID := sha256.Sum256([]byte("authenticated-transition-operation"))
	prepareAttempt, err := newWitnessTransitionAttempt(ctx, witnessPrepare, witnessID, operationID, pending, controllerPrivate, witnessPublic)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := store.signedTransition(ctx, serverConn, prepareAttempt.request, manifest, witnessFinalizeProof{}, witnessPrivate)
	if err != nil {
		t.Fatal("authenticated Prepare", err)
	}
	if err = prepareAttempt.consume(prepared); err != nil {
		t.Fatal("verify Prepare receipt", err)
	}
	if got, err := store.Read(ctx, deployment); err != nil || got != pending {
		t.Fatal("Prepare did not persist pending anchor", got, err)
	}

	finalizeProof, err := signWitnessFinalizeProof(witnessID, pending, operationID, manifest, backup, stateDigest, controllerPrivate)
	if err != nil {
		t.Fatal(err)
	}
	finalizeAttempt, err := newWitnessTransitionAttempt(ctx, witnessFinalize, witnessID, operationID, pending, controllerPrivate, witnessPublic)
	if err != nil {
		t.Fatal(err)
	}
	finalized, err := store.signedTransition(ctx, serverConn, finalizeAttempt.request, manifest, finalizeProof, witnessPrivate)
	if err != nil {
		t.Fatal("authenticated Finalize", err)
	}
	if err = finalizeAttempt.consume(finalized); err != nil {
		t.Fatal("verify Finalize receipt", err)
	}
	stable := identityAnchorRecord{current: pending.pending}
	if got, err := store.Read(ctx, deployment); err != nil || got != stable {
		t.Fatal("Finalize did not persist stable anchor", got, err)
	}

	// Revocation applies to an already-established TLS connection: every
	// operation re-reads the active ACL inside its own write transaction.
	revoke := makeWitnessACLRequest(t, witnessID, deployment, controllerID, certificateHash,
		controllerPublic, witnessControllerRevoke, 1, sha256.Sum256([]byte("authenticated-revoke")),
		witnessControllerPermissionAll, adminPrivate)
	if err = store.ApplyControllerAuthorization(ctx, revoke); err != nil {
		t.Fatal("revoke Controller", err)
	}
	thirdManifest, err := signIdentityBackup(deployment, 3, stable.current.commitment, stateDigest, []byte("third snapshot"), controllerPrivate)
	if err != nil {
		t.Fatal(err)
	}
	thirdCommitment, err := thirdManifest.commitment()
	if err != nil {
		t.Fatal(err)
	}
	thirdPending := identityAnchorRecord{current: stable.current, pending: identityBackupAnchor{
		deployment: deployment, revision: 3, commitment: thirdCommitment,
	}}
	thirdAttempt, err := newWitnessTransitionAttempt(ctx, witnessPrepare, witnessID,
		sha256.Sum256([]byte("revoked-operation")), thirdPending, controllerPrivate, witnessPublic)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.signedTransition(ctx, serverConn, thirdAttempt.request, thirdManifest, witnessFinalizeProof{}, witnessPrivate); !errors.Is(err, ErrWitnessStore) {
		t.Fatal("revoked established TLS peer was authorized", err)
	}
	if got, err := store.Read(ctx, deployment); err != nil || got != stable {
		t.Fatal("revoked peer changed anchor", got, err)
	}
}

func TestSQLiteIdentityRemoteWitnessAuthenticatedPermissionsAndKeyBinding(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db := openSQLiteIdentityIntegrationFixture(t, filepath.Join(t.TempDir(), "permission-witness.db"))
	adminPublic, adminPrivate := pairingKeys(t)
	controllerPublic, controllerPrivate := pairingKeys(t)
	_, wrongPrivate := pairingKeys(t)
	witnessPublic, witnessPrivate := pairingKeys(t)
	witnessID := sha256.Sum256([]byte("permission-witness"))
	deployment := sha256.Sum256([]byte("permission-deployment"))
	controllerID := sha256.Sum256([]byte("prepare-only-controller"))
	store, err := InitSQLiteRemoteWitnessStore(ctx, db, witnessID, adminPublic)
	if err != nil {
		t.Fatal(err)
	}
	first := identityBackupAnchor{deployment: deployment, revision: 1, commitment: sha256.Sum256([]byte("permission-initial"))}
	if err = store.Provision(ctx, first); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	authority, err := newFixtureAuthority(now)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := witnessControllerURI("witness.fixture.invalid", deployment, controllerID)
	if err != nil {
		t.Fatal(err)
	}
	serverConn, _, certificateHash := newWitnessTLSFixture(t, authority, uri, now)
	register := makeWitnessACLRequest(t, witnessID, deployment, controllerID, certificateHash,
		controllerPublic, witnessControllerRegister, 0, sha256.Sum256([]byte("prepare-only-register")),
		witnessControllerPermissionPrepare, adminPrivate)
	if err = store.ApplyControllerAuthorization(ctx, register); err != nil {
		t.Fatal(err)
	}
	stateDigest := sha256.Sum256([]byte("permission-state"))
	backup := []byte("permission snapshot")
	manifest, err := signIdentityBackup(deployment, 2, first.commitment, stateDigest, backup, controllerPrivate)
	if err != nil {
		t.Fatal(err)
	}
	commitment, err := manifest.commitment()
	if err != nil {
		t.Fatal(err)
	}
	pending := identityAnchorRecord{current: first, pending: identityBackupAnchor{
		deployment: deployment, revision: 2, commitment: commitment,
	}}
	operationID := sha256.Sum256([]byte("permission-operation"))

	wrongAttempt, err := newWitnessTransitionAttempt(ctx, witnessPrepare, witnessID, operationID, pending, wrongPrivate, witnessPublic)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.signedTransition(ctx, serverConn, wrongAttempt.request, manifest, witnessFinalizeProof{}, witnessPrivate); !errors.Is(err, ErrWitnessStore) {
		t.Fatal("unregistered transaction signing key was accepted", err)
	}
	if got, err := store.Read(ctx, deployment); err != nil || got != (identityAnchorRecord{current: first}) {
		t.Fatal("wrong transaction key changed anchor", got, err)
	}

	prepareAttempt, err := newWitnessTransitionAttempt(ctx, witnessPrepare, witnessID, operationID, pending, controllerPrivate, witnessPublic)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := store.signedTransition(ctx, serverConn, prepareAttempt.request, manifest, witnessFinalizeProof{}, witnessPrivate)
	if err != nil {
		t.Fatal("Prepare permission was not honored", err)
	}
	if err = prepareAttempt.consume(prepared); err != nil {
		t.Fatal(err)
	}
	proof, err := signWitnessFinalizeProof(witnessID, pending, operationID, manifest, backup, stateDigest, controllerPrivate)
	if err != nil {
		t.Fatal(err)
	}
	finalizeAttempt, err := newWitnessTransitionAttempt(ctx, witnessFinalize, witnessID, operationID, pending, controllerPrivate, witnessPublic)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.signedTransition(ctx, serverConn, finalizeAttempt.request, manifest, proof, witnessPrivate); !errors.Is(err, ErrWitnessStore) {
		t.Fatal("Controller without Finalize permission was authorized", err)
	}
	if got, err := store.Read(ctx, deployment); err != nil || got != pending {
		t.Fatal("denied Finalize changed pending anchor", got, err)
	}
}

func TestSQLiteIdentityRemoteWitnessTLSPrincipalBindsCertificateAndURISAN(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db := openSQLiteIdentityIntegrationFixture(t, filepath.Join(t.TempDir(), "tls-binding-witness.db"))
	adminPublic, adminPrivate := pairingKeys(t)
	controllerPublic, controllerPrivate := pairingKeys(t)
	witnessPublic, witnessPrivate := pairingKeys(t)
	witnessID := sha256.Sum256([]byte("tls-binding-witness"))
	deployment := sha256.Sum256([]byte("tls-binding-deployment"))
	controllerID := sha256.Sum256([]byte("tls-binding-controller"))
	otherControllerID := sha256.Sum256([]byte("other-tls-controller"))
	store, err := InitSQLiteRemoteWitnessStore(ctx, db, witnessID, adminPublic)
	if err != nil {
		t.Fatal(err)
	}
	first := identityBackupAnchor{deployment: deployment, revision: 1, commitment: sha256.Sum256([]byte("tls-binding-initial"))}
	if err = store.Provision(ctx, first); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	authority, err := newFixtureAuthority(now)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := witnessControllerURI("witness.fixture.invalid", deployment, controllerID)
	if err != nil {
		t.Fatal(err)
	}
	otherURI, err := witnessControllerURI("witness.fixture.invalid", deployment, otherControllerID)
	if err != nil {
		t.Fatal(err)
	}
	validServer, _, validCertificateHash := newWitnessTLSFixture(t, authority, uri, now)
	sameURIServer, _, _ := newWitnessTLSFixture(t, authority, uri, now)
	otherURIServer, _, _ := newWitnessTLSFixture(t, authority, otherURI, now)
	register := makeWitnessACLRequest(t, witnessID, deployment, controllerID, validCertificateHash,
		controllerPublic, witnessControllerRegister, 0, sha256.Sum256([]byte("tls-binding-register")),
		witnessControllerPermissionPrepare, adminPrivate)
	if err = store.ApplyControllerAuthorization(ctx, register); err != nil {
		t.Fatal(err)
	}
	manifest, err := signIdentityBackup(deployment, 2, first.commitment, sha256.Sum256([]byte("tls-binding-state")),
		[]byte("tls-binding-snapshot"), controllerPrivate)
	if err != nil {
		t.Fatal(err)
	}
	commitment, err := manifest.commitment()
	if err != nil {
		t.Fatal(err)
	}
	pending := identityAnchorRecord{current: first, pending: identityBackupAnchor{
		deployment: deployment, revision: 2, commitment: commitment,
	}}
	attempt, err := newWitnessTransitionAttempt(ctx, witnessPrepare, witnessID,
		sha256.Sum256([]byte("tls-binding-operation")), pending, controllerPrivate, witnessPublic)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		peer *tls.Conn
	}{
		{"different certificate, same URI SAN", sameURIServer},
		{"different URI SAN", otherURIServer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := store.signedTransition(ctx, tc.peer, attempt.request, manifest, witnessFinalizeProof{}, witnessPrivate); !errors.Is(err, ErrWitnessStore) {
				t.Fatal("unregistered TLS identity was accepted", err)
			}
			if got, err := store.Read(ctx, deployment); err != nil || got != (identityAnchorRecord{current: first}) {
				t.Fatal("unregistered TLS identity changed anchor", got, err)
			}
		})
	}
	receipt, err := store.signedTransition(ctx, validServer, attempt.request, manifest, witnessFinalizeProof{}, witnessPrivate)
	if err != nil {
		t.Fatal("exact registered certificate and URI SAN rejected", err)
	}
	if err = attempt.consume(receipt); err != nil {
		t.Fatal(err)
	}
}

func TestSQLiteIdentityRemoteWitnessTLSAndTransactionKeysMustBeDistinct(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db := openSQLiteIdentityIntegrationFixture(t, filepath.Join(t.TempDir(), "distinct-keys-witness.db"))
	adminPublic, adminPrivate := pairingKeys(t)
	controllerPublic, controllerPrivate := pairingKeys(t)
	witnessPublic, witnessPrivate := pairingKeys(t)
	witnessID := sha256.Sum256([]byte("distinct-keys-witness"))
	deployment := sha256.Sum256([]byte("distinct-keys-deployment"))
	controllerID := sha256.Sum256([]byte("distinct-keys-controller"))
	store, err := InitSQLiteRemoteWitnessStore(ctx, db, witnessID, adminPublic)
	if err != nil {
		t.Fatal(err)
	}
	first := identityBackupAnchor{deployment: deployment, revision: 1, commitment: sha256.Sum256([]byte("distinct-keys-initial"))}
	if err = store.Provision(ctx, first); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	authority, err := newFixtureAuthority(now)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := witnessControllerURI("witness.fixture.invalid", deployment, controllerID)
	if err != nil {
		t.Fatal(err)
	}
	serverConn, _, certificateHash := newWitnessTLSFixtureWithPrivateKey(t, authority, uri, now, controllerPrivate)
	register := makeWitnessACLRequest(t, witnessID, deployment, controllerID, certificateHash,
		controllerPublic, witnessControllerRegister, 0, sha256.Sum256([]byte("distinct-keys-register")),
		witnessControllerPermissionPrepare, adminPrivate)
	if err = store.ApplyControllerAuthorization(ctx, register); err != nil {
		t.Fatal(err)
	}
	stateDigest := sha256.Sum256([]byte("distinct-keys-state"))
	manifest, err := signIdentityBackup(deployment, 2, first.commitment, stateDigest, []byte("distinct-keys-snapshot"), controllerPrivate)
	if err != nil {
		t.Fatal(err)
	}
	commitment, err := manifest.commitment()
	if err != nil {
		t.Fatal(err)
	}
	pending := identityAnchorRecord{current: first, pending: identityBackupAnchor{
		deployment: deployment, revision: 2, commitment: commitment,
	}}
	attempt, err := newWitnessTransitionAttempt(ctx, witnessPrepare, witnessID,
		sha256.Sum256([]byte("distinct-keys-operation")), pending, controllerPrivate, witnessPublic)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.signedTransition(ctx, serverConn, attempt.request, manifest, witnessFinalizeProof{}, witnessPrivate); !errors.Is(err, ErrWitnessStore) {
		t.Fatal("TLS certificate key was reused as the transaction signing key", err)
	}
	if got, err := store.Read(ctx, deployment); err != nil || got != (identityAnchorRecord{current: first}) {
		t.Fatal("reused TLS/transaction key changed anchor", got, err)
	}
}

func TestSQLiteIdentityRemoteWitnessTLSCertificateKeyMustNotReuseOperatorOrWitnessKey(t *testing.T) {
	for _, role := range []string{"operator", "witness"} {
		t.Run(role, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			db := openSQLiteIdentityIntegrationFixture(t, filepath.Join(t.TempDir(), "role-key-witness.db"))
			adminPublic, adminPrivate := pairingKeys(t)
			controllerPublic, controllerPrivate := pairingKeys(t)
			witnessPublic, witnessPrivate := pairingKeys(t)
			witnessID := sha256.Sum256([]byte("role-key-witness-" + role))
			deployment := sha256.Sum256([]byte("role-key-deployment-" + role))
			controllerID := sha256.Sum256([]byte("role-key-controller-" + role))
			store, err := InitSQLiteRemoteWitnessStore(ctx, db, witnessID, adminPublic)
			if err != nil {
				t.Fatal(err)
			}
			first := identityBackupAnchor{deployment: deployment, revision: 1, commitment: sha256.Sum256([]byte("role-key-initial-" + role))}
			if err = store.Provision(ctx, first); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			authority, err := newFixtureAuthority(now)
			if err != nil {
				t.Fatal(err)
			}
			uri, err := witnessControllerURI("witness.fixture.invalid", deployment, controllerID)
			if err != nil {
				t.Fatal(err)
			}
			tlsPrivate := adminPrivate
			if role == "witness" {
				tlsPrivate = witnessPrivate
			}
			serverConn, _, certificateHash := newWitnessTLSFixtureWithPrivateKey(t, authority, uri, now, tlsPrivate)
			register := makeWitnessACLRequest(t, witnessID, deployment, controllerID, certificateHash,
				controllerPublic, witnessControllerRegister, 0, sha256.Sum256([]byte("role-key-register-"+role)),
				witnessControllerPermissionPrepare, adminPrivate)
			if err = store.ApplyControllerAuthorization(ctx, register); err != nil {
				t.Fatal(err)
			}
			stateDigest := sha256.Sum256([]byte("role-key-state-" + role))
			manifest, err := signIdentityBackup(deployment, 2, first.commitment, stateDigest, []byte("role-key-snapshot-"+role), controllerPrivate)
			if err != nil {
				t.Fatal(err)
			}
			commitment, err := manifest.commitment()
			if err != nil {
				t.Fatal(err)
			}
			pending := identityAnchorRecord{current: first, pending: identityBackupAnchor{
				deployment: deployment, revision: 2, commitment: commitment,
			}}
			attempt, err := newWitnessTransitionAttempt(ctx, witnessPrepare, witnessID,
				sha256.Sum256([]byte("role-key-operation-"+role)), pending, controllerPrivate, witnessPublic)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = store.signedTransition(ctx, serverConn, attempt.request, manifest, witnessFinalizeProof{}, witnessPrivate); !errors.Is(err, ErrWitnessStore) {
				t.Fatalf("TLS certificate key reused as %s key was accepted: %v", role, err)
			}
			if got, err := store.Read(ctx, deployment); err != nil || got != (identityAnchorRecord{current: first}) {
				t.Fatalf("TLS certificate key reused as %s key changed anchor: %v %v", role, got, err)
			}
		})
	}
}

func TestSQLiteIdentityRemoteWitnessRevocationSerializesWithStage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db := openSQLiteIdentityIntegrationFixture(t, filepath.Join(t.TempDir(), "revocation-race-witness.db"))
	adminPublic, adminPrivate := pairingKeys(t)
	controllerPublic, controllerPrivate := pairingKeys(t)
	witnessPublic, witnessPrivate := pairingKeys(t)
	witnessID := sha256.Sum256([]byte("revocation-race-witness"))
	deployment := sha256.Sum256([]byte("revocation-race-deployment"))
	controllerID := sha256.Sum256([]byte("revocation-race-controller"))
	store, err := InitSQLiteRemoteWitnessStore(ctx, db, witnessID, adminPublic)
	if err != nil {
		t.Fatal(err)
	}
	first := identityBackupAnchor{deployment: deployment, revision: 1, commitment: sha256.Sum256([]byte("revocation-race-initial"))}
	if err = store.Provision(ctx, first); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	authority, err := newFixtureAuthority(now)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := witnessControllerURI("witness.fixture.invalid", deployment, controllerID)
	if err != nil {
		t.Fatal(err)
	}
	serverConn, _, certificateHash := newWitnessTLSFixture(t, authority, uri, now)
	register := makeWitnessACLRequest(t, witnessID, deployment, controllerID, certificateHash,
		controllerPublic, witnessControllerRegister, 0, sha256.Sum256([]byte("revocation-race-register")),
		witnessControllerPermissionAll, adminPrivate)
	if err = store.ApplyControllerAuthorization(ctx, register); err != nil {
		t.Fatal(err)
	}
	stateDigest := sha256.Sum256([]byte("revocation-race-state"))
	manifest, err := signIdentityBackup(deployment, 2, first.commitment, stateDigest, []byte("revocation-race-snapshot"), controllerPrivate)
	if err != nil {
		t.Fatal(err)
	}
	commitment, err := manifest.commitment()
	if err != nil {
		t.Fatal(err)
	}
	pending := identityAnchorRecord{current: first, pending: identityBackupAnchor{
		deployment: deployment, revision: 2, commitment: commitment,
	}}
	operationID := sha256.Sum256([]byte("revocation-race-transition"))
	attempt, err := newWitnessTransitionAttempt(ctx, witnessPrepare, witnessID, operationID, pending, controllerPrivate, witnessPublic)
	if err != nil {
		t.Fatal(err)
	}
	revoke := makeWitnessACLRequest(t, witnessID, deployment, controllerID, certificateHash,
		controllerPublic, witnessControllerRevoke, 1, sha256.Sum256([]byte("revocation-race-revoke")),
		witnessControllerPermissionAll, adminPrivate)

	start := make(chan struct{})
	stageResult := make(chan error, 1)
	revokeResult := make(chan error, 1)
	go func() {
		<-start
		_, stageErr := store.signedTransition(ctx, serverConn, attempt.request, manifest, witnessFinalizeProof{}, witnessPrivate)
		stageResult <- stageErr
	}()
	go func() {
		<-start
		revokeResult <- store.ApplyControllerAuthorization(ctx, revoke)
	}()
	close(start)
	stageErr := <-stageResult
	revokeErr := <-revokeResult
	if revokeErr != nil {
		t.Fatal("REVOKE did not serialize with Stage", revokeErr)
	}
	authorization, err := store.ReadControllerAuthorization(ctx, deployment, controllerID)
	if err != nil || authorization.state != "REVOKED" {
		t.Fatal("Controller was not revoked", authorization, err)
	}
	got, err := store.Read(ctx, deployment)
	if err != nil {
		t.Fatal(err)
	}
	if stageErr == nil {
		if got != pending {
			t.Fatal("successful Stage did not commit before REVOKE", got)
		}
	} else {
		if !errors.Is(stageErr, ErrWitnessStore) && !errors.Is(stageErr, ErrWitnessConflict) {
			t.Fatal("unexpected Stage error", stageErr)
		}
		if got != (identityAnchorRecord{current: first}) {
			t.Fatal("denied Stage changed anchor", got)
		}
	}
}
