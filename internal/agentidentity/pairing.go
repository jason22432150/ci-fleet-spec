package agentidentity

import (
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "crypto/sha256"
 "errors"
 "sync"
 "time"
)

var ErrPairing = errors.New("agent pairing unavailable")

const pairingLifetime = 2*time.Minute
const maxPendingPairings = 256

// Invitation is confidential, transferable only via an approved trusted
// channel. The token is random, not a human-entered short numeric code.
// Never log or persist invitations. ControllerPin is an out-of-band
// expected server identity, not proof that TLS has been authenticated.
type Invitation struct {
 Token [32]byte
 ControllerPin [32]byte
 AgentID string
 HostID string
}

type pendingPairing struct {
 agentID,hostID,fingerprint string
 expires time.Time
}

// Pairing is a bounded in-memory enrollment gate. Do not copy it.
// Only a locally approved public key can be enrolled. Transport trust,
// certificate issuance, durable revocation and session fencing are separate.
type Pairing struct {
 mu sync.Mutex
 registry *Registry
 pin [32]byte
 clock func()time.Time
 lastNow time.Time
 pending map[[32]byte]pendingPairing
 store *SQLiteIdentityStore
}

func NewPairing(r *Registry,pin [32]byte)(*Pairing,error){
 return newPairing(r,pin,time.Now)
}

// NewDurablePairing persists successful enrollments through the supplied
// identity store. The caller must restore and validate the Registry first.
// Pending invitations remain memory-only and expire on Controller restart.
func NewDurablePairing(r *Registry,pin [32]byte,store *SQLiteIdentityStore)(*Pairing,error){
 if store==nil{return nil,ErrPairing}
 p,err:=newPairing(r,pin,time.Now)
 if err!=nil{return nil,err}
 p.store=store
 return p,nil
}

func newPairing(r *Registry,pin [32]byte,clock func()time.Time)(*Pairing,error){
 if r==nil||pin==([32]byte{})||clock==nil{return nil,ErrPairing}
 return &Pairing{registry:r,pin:pin,clock:clock,pending:make(map[[32]byte]pendingPairing)},nil
}

// Called under lock. Clock rollback denies both issuance and redemption.
func(p *Pairing)observe() (time.Time,error){
 if p.clock==nil||p.registry==nil||p.pending==nil{return time.Time{},ErrPairing}
 now:=p.clock()
 if now.IsZero()||now.Before(p.lastNow){return time.Time{},ErrPairing}
 p.lastNow=now
 return now,nil
}

// IssueApproved requires trusted local approval of IDs, public key and
// controller pin. It does not accept network-supplied approval claims.
// Store only a token digest, not the raw token.
func(p *Pairing)IssueApproved(agentID,hostID string,key ed25519.PublicKey)(Invitation,error){
 if p==nil||!validID(agentID)||!validID(hostID){return Invitation{},ErrPairing}
 fp,err:=fingerprint(key);if err!=nil{return Invitation{},ErrPairing}
 p.mu.Lock();defer p.mu.Unlock()
 now,err:=p.observe();if err!=nil{return Invitation{},err}
 for digest,entry:=range p.pending{if !now.Before(entry.expires){delete(p.pending,digest)}}
 if len(p.pending)>=maxPendingPairings{return Invitation{},ErrPairing}
 var token [32]byte
 if _,err=rand.Read(token[:]);err!=nil||token==([32]byte{}){return Invitation{},ErrPairing}
 digest:=sha256.Sum256(token[:])
 if _,ok:=p.pending[digest];ok{return Invitation{},ErrPairing}
 p.pending[digest]=pendingPairing{agentID,hostID,fp,now.Add(pairingLifetime)}
 return Invitation{Token:token,ControllerPin:p.pin,AgentID:agentID,HostID:hostID},nil
}

// ProofMessage binds possession to this exact invitation and expected
// controller pin. Fixed-width fields and NUL-delimited validated IDs
// make the domain unambiguous. Sign only after trusted pin verification.
func(i Invitation)ProofMessage()([]byte,error){
 if i.Token==([32]byte{})||i.ControllerPin==([32]byte{})||!validID(i.AgentID)||!validID(i.HostID){return nil,ErrPairing}
 msg:=append([]byte("cifleet-agent-pairing-v1\x00"),i.ControllerPin[:]...)
 msg=append(msg,i.Token[:]...)
 msg=append(msg,[]byte(i.AgentID)...);msg=append(msg,0)
 msg=append(msg,[]byte(i.HostID)...);msg=append(msg,0)
 return msg,nil
}

// Redeem accepts one attempt per issued token, even if the signature or
// public key is wrong. Caller must already have a protected enrollment
// channel. This verifies key possession, not the connection's TLS state.
func(p *Pairing)Redeem(token [32]byte,key ed25519.PublicKey,signature []byte)(Binding,error){
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
 return p.RedeemContext(ctx,token,key,signature)
}

// RedeemContext consumes one attempt per known invitation. Durable mode
// commits the identity before publishing it to the in-memory Registry.
func(p *Pairing)RedeemContext(ctx context.Context,token [32]byte,key ed25519.PublicKey,signature []byte)(Binding,error){
 if p==nil||ctx==nil||ctx.Err()!=nil||token==([32]byte{}){return Binding{},ErrPairing}
 p.mu.Lock();defer p.mu.Unlock()
 now,err:=p.observe();if err!=nil{return Binding{},err}
 digest:=sha256.Sum256(token[:])
 entry,ok:=p.pending[digest]
 if !ok{return Binding{},ErrPairing}
 delete(p.pending,digest)
 if !now.Before(entry.expires){return Binding{},ErrPairing}
 fp,err:=fingerprint(key)
 if err!=nil||fp!=entry.fingerprint||len(signature)!=ed25519.SignatureSize{return Binding{},ErrPairing}
 invitation:=Invitation{Token:token,ControllerPin:p.pin,AgentID:entry.agentID,HostID:entry.hostID}
 msg,err:=invitation.ProofMessage()
 if err!=nil||!ed25519.Verify(key,msg,signature){return Binding{},ErrPairing}
 var b Binding
 if p.store!=nil{b,err=p.store.RegisterApproved(ctx,p.registry,entry.agentID,entry.hostID,key)}else{b,err=p.registry.RegisterApproved(entry.agentID,entry.hostID,key)}
 if err!=nil{return Binding{},ErrPairing}
 return b,nil
}
