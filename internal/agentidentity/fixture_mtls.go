package agentidentity

import (
 "crypto/ed25519"
 "crypto/tls"
 "crypto/x509"
 "time"
)

// resolveFixtureClient is used both during the handshake and before each
// subsequent operation. The state must originate from the server TLS
// connection, never a request payload. A binding is not execution authority.
func resolveFixtureClient(r *Registry,s tls.ConnectionState,now time.Time)(Binding,error){
 if r==nil||now.IsZero()||s.Version!=tls.VersionTLS13||s.DidResume||
  len(s.VerifiedChains)==0||len(s.PeerCertificates)!=1{return Binding{},errFixtureTLS}
 leaf:=s.PeerCertificates[0]
 if leaf==nil||leaf.IsCA||now.Before(leaf.NotBefore)||!now.Before(leaf.NotAfter)||
  len(leaf.ExtKeyUsage)!=1||leaf.ExtKeyUsage[0]!=x509.ExtKeyUsageClientAuth||
  leaf.KeyUsage!=x509.KeyUsageDigitalSignature||len(leaf.URIs)!=1{return Binding{},errFixtureTLS}
 key,ok:=leaf.PublicKey.(ed25519.PublicKey);if !ok{return Binding{},errFixtureTLS}
 b,err:=r.ResolveVerifiedPeerKey(key)
 if err!=nil||leaf.Subject.CommonName!=b.AgentID||leaf.URIs[0].String()!=fixtureAgentURI(b).String(){return Binding{},errFixtureTLS}
 // Check chain validity again for long-lived connections.
 for _,chain:=range s.VerifiedChains{
  if len(chain)!=2||!chain[0].Equal(leaf){continue}
  root:=chain[1]
  if !now.Before(root.NotBefore)&&now.Before(root.NotAfter){return b,nil}
 }
 return Binding{},errFixtureTLS
}

func fixtureMutualServer(a *fixtureAuthority,base *tls.Config,r *Registry)(*tls.Config,error){
 if a==nil||a.root==nil||base==nil||r==nil||len(base.Certificates)!=1{return nil,errFixtureTLS}
 roots:=x509.NewCertPool();roots.AddCert(a.root)
 cfg:=base.Clone()
 cfg.MinVersion=tls.VersionTLS13
 cfg.ClientAuth=tls.RequireAndVerifyClientCert
 cfg.ClientCAs=roots
 cfg.SessionTicketsDisabled=true
 cfg.VerifyConnection=func(s tls.ConnectionState)error{
  _,err:=resolveFixtureClient(r,s,time.Now())
  return err
 }
 return cfg,nil
}

// fixtureMutualClient preserves normal server verification and pinning,
// and supplies only the Agent's own client certificate and private key.
func fixtureMutualClient(root []byte,pin [32]byte,der []byte,key ed25519.PrivateKey)(*tls.Config,error){
 if len(key)!=ed25519.PrivateKeySize||len(der)==0||len(der)>16384{return nil,errFixtureTLS}
 leaf,err:=x509.ParseCertificate(append([]byte(nil),der...));if err!=nil{return nil,errFixtureTLS}
 pub,ok:=leaf.PublicKey.(ed25519.PublicKey)
 if !ok||!pub.Equal(key.Public())||leaf.IsCA||len(leaf.ExtKeyUsage)!=1||leaf.ExtKeyUsage[0]!=x509.ExtKeyUsageClientAuth{return nil,errFixtureTLS}
 cfg,err:=fixtureClientTLS(root,pin);if err!=nil{return nil,err}
 cfg.Certificates=[]tls.Certificate{{Certificate:[][]byte{leaf.Raw},PrivateKey:append(ed25519.PrivateKey(nil),key...),Leaf:leaf}}
 return cfg,nil
}

// authorizeFixtureConnection rejects incomplete handshakes. Call again
// for each operation; it does not fence a subsequent external side effect.
func authorizeFixtureConnection(r *Registry,c *tls.Conn)(Binding,error){
 if c==nil{return Binding{},errFixtureTLS}
 s:=c.ConnectionState()
 if !s.HandshakeComplete{return Binding{},errFixtureTLS}
 return resolveFixtureClient(r,s,time.Now())
}
