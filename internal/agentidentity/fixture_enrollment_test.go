package agentidentity

import (
 "crypto/ed25519"
 "crypto/x509"
 "testing"
 "time"
)

func newEnrollmentTest(t *testing.T)(*fixtureAuthority,*Pairing,*fixtureEnrollment){
 t.Helper()
 now:=time.Now().UTC().Truncate(time.Second)
 a,err:=newFixtureAuthority(now);if err!=nil{t.Fatal(err)}
 sc,pin,err:=a.serverTLS(now);if err!=nil{t.Fatal(err)}
 p,err:=NewPairing(NewRegistry(),pin);if err!=nil{t.Fatal(err)}
 e,err:=newFixtureEnrollment(a,p,sc.Certificates[0].Certificate[0]);if err!=nil{t.Fatal(err)}
 return a,p,e
}

func TestAgentClientCertificate(t *testing.T){
 a,p,e:=newEnrollmentTest(t)
 pub,priv:=pairingKeys(t)
 i,err:=p.IssueApproved("agent-a","host-a",pub);if err!=nil{t.Fatal(err)}
 sig:=pairingSign(t,i,priv)
 der,err:=e.redeemClientCertificate(i.Token,pub,sig);if err!=nil{t.Fatal(err)}
 cert,err:=x509.ParseCertificate(der);if err!=nil{t.Fatal(err)}
 certKey,ok:=cert.PublicKey.(ed25519.PublicKey)
 if !ok||!pub.Equal(certKey)||cert.IsCA||len(cert.URIs)!=1||
 cert.URIs[0].String()!="spiffe://cifleet.fixture.invalid/host/host-a/agent/agent-a"||
 len(cert.ExtKeyUsage)!=1||cert.ExtKeyUsage[0]!=x509.ExtKeyUsageClientAuth||
 cert.NotAfter.Sub(cert.NotBefore)>5*time.Minute||cert.NotAfter.After(a.root.NotAfter){t.Fatal("incorrect client certificate")}
 roots:=x509.NewCertPool();roots.AddCert(a.root)
 opts:=x509.VerifyOptions{Roots:roots,KeyUsages:[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
 if _,err=cert.Verify(opts);err!=nil{t.Fatal(err)}
 opts.KeyUsages=[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
 if _,err=cert.Verify(opts);err==nil{t.Fatal("client certificate accepted as server")}
 opts.KeyUsages=[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth};opts.CurrentTime=cert.NotAfter.Add(time.Second)
 if _,err=cert.Verify(opts);err==nil{t.Fatal("expired certificate accepted")}
 if der,err=e.redeemClientCertificate(i.Token,pub,sig);err!=ErrPairing||der!=nil{t.Fatal("replay issued certificate")}
 if err=p.registry.Revoke("agent-a");err!=nil{t.Fatal(err)}
 if _,err=p.registry.ResolveVerifiedPeerKey(pub);err!=ErrIdentity{t.Fatal("revoked binding accepted")}
}

func TestAgentClientCertificateDenied(t *testing.T){
 a,p,e:=newEnrollmentTest(t)
 pub,priv:=pairingKeys(t)
 i,err:=p.IssueApproved("agent-a","host-a",pub);if err!=nil{t.Fatal(err)}
 sig:=pairingSign(t,i,priv);sig[0]^=1
 if der,err:=e.redeemClientCertificate(i.Token,pub,sig);err!=ErrPairing||der!=nil{t.Fatal("bad proof issued certificate")}
 if _,err=p.registry.ResolveVerifiedPeerKey(pub);err!=ErrIdentity{t.Fatal("bad proof registered")}
 i,err=p.IssueApproved("agent-a","host-a",pub);if err!=nil{t.Fatal(err)}
 // Inject expired issuer after enrollment construction, proving a
 // partial registration cannot be used following issuance failure.
 a.root.NotAfter=time.Now().Add(-time.Minute)
 if der,err:=e.redeemClientCertificate(i.Token,pub,pairingSign(t,i,priv));err!=ErrPairing||der!=nil{t.Fatal("expired issuer succeeded")}
 if _,err=p.registry.ResolveVerifiedPeerKey(pub);err!=ErrIdentity{t.Fatal("partial enrollment active")}
 if _,err=p.registry.RegisterApproved("agent-a","host-a",pub);err!=ErrIdentity{t.Fatal("partial enrollment reused")}
}

func TestAgentClientCertificateIssuerBinding(t *testing.T){
 a,p,_:=newEnrollmentTest(t)
 sc,_,err:=a.serverTLS(time.Now().UTC().Truncate(time.Second));if err!=nil{t.Fatal(err)}
 if _,err=newFixtureEnrollment(a,p,sc.Certificates[0].Certificate[0]);err!=errFixtureTLS{t.Fatal("different server pin accepted")}
}
