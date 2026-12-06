package agentidentity

import (
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "crypto/sha256"
 "crypto/x509"
 "crypto/x509/pkix"
 "net/url"
 "time"
)

// fixtureEnrollment ties the issuer to a single server pin and pairing gate.
// Only disposable, controller-local calls are supported; no network API.
type fixtureEnrollment struct {
 authority *fixtureAuthority
 pairing *Pairing
}

func newFixtureEnrollment(a *fixtureAuthority,p *Pairing,serverDER []byte)(*fixtureEnrollment,error){
 if a==nil||a.root==nil||p==nil||p.registry==nil||len(serverDER)==0||len(serverDER)>16384{return nil,errFixtureTLS}
 leaf,err:=x509.ParseCertificate(serverDER)
 if err!=nil||leaf.IsCA||sha256.Sum256(leaf.RawSubjectPublicKeyInfo)!=p.pin{return nil,errFixtureTLS}
 roots:=x509.NewCertPool();roots.AddCert(a.root)
 if _,err=leaf.Verify(x509.VerifyOptions{Roots:roots,DNSName:fixtureControllerName,KeyUsages:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}});err!=nil{return nil,errFixtureTLS}
 return &fixtureEnrollment{authority:a,pairing:p},nil
}

func fixtureAgentURI(b Binding)*url.URL{
 return &url.URL{Scheme:"spiffe",Host:"cifleet.fixture.invalid",Path:"/host/"+b.HostID+"/agent/"+b.AgentID}
}

// redeemClientCertificate consumes a proof before issuance. A failure
// after registration leaves a revoked tombstone, never a retry permit.
// The private key remains exclusively with the Agent.
func(e *fixtureEnrollment)redeemClientCertificate(token [32]byte,pub ed25519.PublicKey,proof []byte)([]byte,error){
 if e==nil||e.authority==nil||e.pairing==nil{return nil,ErrPairing}
 if len(pub)!=ed25519.PublicKeySize{return nil,ErrPairing}
 key:=append(ed25519.PublicKey(nil),pub...)
 b,err:=e.pairing.Redeem(token,key,proof)
 if err!=nil{return nil,ErrPairing}
 der,err:=e.authority.issueAgentLeaf(b,key,time.Now().UTC().Truncate(time.Second))
 if err!=nil{
  if e.pairing.store!=nil{
   ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
   revokeErr:=e.pairing.store.Revoke(ctx,e.pairing.registry,b.AgentID)
   cancel()
   if revokeErr!=nil{_ = e.pairing.registry.Revoke(b.AgentID)}
  }else{_ = e.pairing.registry.Revoke(b.AgentID)}
  return nil,ErrPairing
 }
 current,err:=e.pairing.registry.ResolveVerifiedPeerKey(key)
 if err!=nil||current!=b{return nil,ErrPairing}
 return der,nil
}

// Private issuer helper; only call after approved proof. A certificate
// is not authorization: every authenticated request must check registry.
func(a *fixtureAuthority)issueAgentLeaf(b Binding,key ed25519.PublicKey,now time.Time)([]byte,error){
 if a==nil||a.root==nil||len(a.key)!=ed25519.PrivateKeySize||now.IsZero()||
  now.Before(a.root.NotBefore)||!now.Before(a.root.NotAfter)||b.Revoked||
  !validID(b.AgentID)||!validID(b.HostID){return nil,errFixtureTLS}
 fp,err:=fingerprint(key);if err!=nil||fp!=b.KeyFingerprint{return nil,errFixtureTLS}
 serial,err:=fixtureSerial();if err!=nil{return nil,errFixtureTLS}
 expiry:=now.Add(5*time.Minute);if expiry.After(a.root.NotAfter){expiry=a.root.NotAfter}
 if !expiry.After(now){return nil,errFixtureTLS}
 template:=&x509.Certificate{
  SerialNumber:serial,Subject:pkix.Name{CommonName:b.AgentID},
  URIs:[]*url.URL{fixtureAgentURI(b)},NotBefore:now,NotAfter:expiry,
  BasicConstraintsValid:true,KeyUsage:x509.KeyUsageDigitalSignature,
  ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
 }
 der,err:=x509.CreateCertificate(rand.Reader,template,a.root,key,a.key)
 if err!=nil{return nil,errFixtureTLS}
 return der,nil
}
