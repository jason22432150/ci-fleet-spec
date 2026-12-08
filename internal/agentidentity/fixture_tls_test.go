package agentidentity

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// net.Pipe performs real TLS handshakes without opening a network listener.
func fixtureHandshake(t *testing.T, sc, cc *tls.Config, want bool) {
	t.Helper()
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	deadline := time.Now().Add(5*time.Second)
	if err := left.SetDeadline(deadline); err != nil { t.Fatal(err) }
	if err := right.SetDeadline(deadline); err != nil { t.Fatal(err) }
	server, client := tls.Server(left, sc), tls.Client(right, cc)
	done := make(chan error, 1)
	go func(){ done <- server.Handshake() }()
	err := client.Handshake()
	if err != nil { _ = right.Close() }
	serverErr := <-done
	if !want {
		if err == nil { t.Fatal("untrusted controller accepted") }
		return
	}
	if err != nil || serverErr != nil { t.Fatal("trusted handshake failed", err, serverErr) }
	state := client.ConnectionState()
	if !state.HandshakeComplete || state.Version != tls.VersionTLS13 || len(state.VerifiedChains) == 0 {
		t.Fatal("verified TLS 1.3 required")
	}
	if len(server.ConnectionState().PeerCertificates) != 0 {
		t.Fatal("unexpected client identity")
	}
}

func TestAgentControllerTLS(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	a, err := newFixtureAuthority(now)
	if err != nil { t.Fatal(err) }
	sc, pin, err := a.serverTLS(now)
	if err != nil { t.Fatal(err) }
	other, err := newFixtureAuthority(now)
	if err != nil { t.Fatal(err) }
	otherSC, otherPin, err := a.serverTLS(now)
	if err != nil { t.Fatal(err) }
	for _, name := range []string{"trusted","wrong pin","wrong CA","same CA wrong leaf","wrong hostname","expired","not yet valid","old TLS"} {
		t.Run(name, func(t *testing.T){
			root, expected := a.root.Raw, pin
			server := sc.Clone()
			switch name {
			case "wrong pin": expected = otherPin
			case "wrong CA": root = other.root.Raw
			case "same CA wrong leaf": server = otherSC.Clone()
			case "old TLS":
				server.MinVersion = tls.VersionTLS12
				server.MaxVersion = tls.VersionTLS12
			}
			client, err := fixtureClientTLS(root, expected)
			if err != nil { t.Fatal(err) }
			client.Time = func() time.Time { return now }
			switch name {
			case "wrong hostname": client.ServerName = "different.fixture.invalid"
			case "expired": client.Time = func() time.Time { return now.Add(11*time.Minute) }
			case "not yet valid": client.Time = func() time.Time { return now.Add(-time.Second) }
			}
			fixtureHandshake(t, server, client, name == "trusted")
		})
	}
	if _, err := fixtureClientTLS(a.root.Raw, [32]byte{}); err != errFixtureTLS { t.Fatal("missing pin") }
	if _, err := fixtureClientTLS(sc.Certificates[0].Certificate[0], pin); err != errFixtureTLS { t.Fatal("leaf trusted as CA") }
	if _, err := fixtureClientTLS([]byte("invalid"), pin); err != errFixtureTLS { t.Fatal("invalid CA accepted") }
}

func TestAgentControllerTLSPairingPin(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	a, err := newFixtureAuthority(now)
	if err != nil { t.Fatal(err) }
	sc, pin, err := a.serverTLS(now)
	if err != nil { t.Fatal(err) }
	p, err := NewPairing(NewRegistry(), pin)
	if err != nil { t.Fatal(err) }
	pub, priv := pairingKeys(t)
	i, err := p.IssueApproved("agent-a", "host-a", pub)
	if err != nil { t.Fatal(err) }
	cc, err := fixtureClientTLS(a.root.Raw, i.ControllerPin)
	if err != nil { t.Fatal(err) }
	fixtureHandshake(t, sc, cc, true)
	// Local proof only after verified handshake; no network enrollment API.
	b, err := p.Redeem(i.Token, pub, pairingSign(t,i,priv))
	if err != nil || b.AgentID != "agent-a" { t.Fatal("pairing proof", err) }
}
