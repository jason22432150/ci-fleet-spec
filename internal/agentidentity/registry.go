// Package agentidentity binds authenticated peer keys to locally approved
// Agent identities. This in-memory registry is not a pairing or TLS verifier.
package agentidentity

import (
 "crypto/ed25519"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "sync"
)

var ErrIdentity = errors.New("agent identity unavailable")

type Binding struct {
 AgentID string
 HostID string
 KeyFingerprint string
 Revoked bool
}

// Registry is controller-owned and never accepts identity claims from a
// network request directly. Retained revocations prevent reuse during this
// registry lifetime. Persistence and verified TLS transport are separate.
type Registry struct {
 mu sync.RWMutex
 byAgent map[string]Binding
 byKey map[string]string
}

func NewRegistry()*Registry{
 return &Registry{byAgent:make(map[string]Binding),byKey:make(map[string]string)}
}

// IDs are opaque, case-sensitive, bounded local identifiers, not paths.
func validID(s string)bool{
 if len(s)<1||len(s)>64{return false}
 for i,c:=range []byte(s){
  if c>='a'&&c<='z'||c>='0'&&c<='9'{continue}
  if i>0&&(c=='-'||c=='_'){continue}
  return false
 }
 return true
}

func fingerprint(key ed25519.PublicKey)(string,error){
 if len(key)!=ed25519.PublicKeySize{return "",ErrIdentity}
 // Fingerprint the raw Ed25519 public key under an explicit domain.
 // Never store a private key or retain the input slice.
 h:=sha256.New()
 h.Write([]byte("cifleet-agent-ed25519-v1\x00"))
 h.Write(key)
 return hex.EncodeToString(h.Sum(nil)),nil
}

// RegisterApproved is for a controller-local, already authorized enrollment
// only. It does not prove possession, approve pairing or authenticate a peer.
func(r *Registry)RegisterApproved(agentID,hostID string,key ed25519.PublicKey)(Binding,error){
 if r==nil||!validID(agentID)||!validID(hostID){return Binding{},ErrIdentity}
 fp,err:=fingerprint(key);if err!=nil{return Binding{},err}
 r.mu.Lock();defer r.mu.Unlock()
 if r.byAgent==nil||r.byKey==nil||len(r.byAgent)>=4096{return Binding{},ErrIdentity}
 if _,ok:=r.byAgent[agentID];ok{return Binding{},ErrIdentity}
 if _,ok:=r.byKey[fp];ok{return Binding{},ErrIdentity}
 b:=Binding{AgentID:agentID,HostID:hostID,KeyFingerprint:fp}
 r.byAgent[agentID]=b;r.byKey[fp]=agentID
 return b,nil
}

// ResolveVerifiedPeerKey MUST receive a key extracted from a successfully
// authenticated peer, never a key supplied in an application message.
// This lookup by itself is NOT proof of possession or a TLS check.
func(r *Registry)ResolveVerifiedPeerKey(key ed25519.PublicKey)(Binding,error){
 if r==nil{return Binding{},ErrIdentity}
 fp,err:=fingerprint(key);if err!=nil{return Binding{},err}
 r.mu.RLock();defer r.mu.RUnlock()
 id,ok:=r.byKey[fp];if !ok{return Binding{},ErrIdentity}
 b,ok:=r.byAgent[id]
 if !ok||b.Revoked||b.KeyFingerprint!=fp{return Binding{},ErrIdentity}
 return b,nil
}

// Revoke is controller-local and irreversible within this registry.
// Consumers must resolve on every authorization, not cache a binding.
func(r *Registry)Revoke(agentID string)error{
 if r==nil||!validID(agentID){return ErrIdentity}
 r.mu.Lock();defer r.mu.Unlock()
 b,ok:=r.byAgent[agentID];if !ok{return ErrIdentity}
 b.Revoked=true;r.byAgent[agentID]=b
 return nil
}
