package capacity

import (
 "bytes"
 "context"
 "errors"
 "fmt"
 "maps"
 "math"
 "sync"
 "time"
)

var ErrDurableHalted = errors.New("durable ledger halted; reconciliation required")

// The store is trusted and exclusively owned by this controller. This
// private contract permits fault injection without a production DB driver.
type durableStore interface {
 saveBound(context.Context,int64,Checkpoint,[]byte)(int64,error)
 Load(context.Context)(StoredCheckpoint,error)
}

// DurableLedger is an offline single-controller accounting foundation.
// Never copy it. No live launch, restoration, automatic retry, or reset.
// Only a newly initialized generation is admitted. A failed or ambiguous
// write permanently halts this instance, even if the DB actually committed.
type DurableLedger struct {
 mu sync.Mutex
 ledger *Ledger
 store durableStore
 generation string
 revision int64
 acknowledged []byte
 clock func()time.Time
 lastObserved time.Time
 halted bool
 reviewRevision int64
 reviewRounds map[string]reviewSlot
}

// NewDurableLedger requires a caller-owned, dedicated SQLite store. It
// inserts an empty checkpoint only; an existing row is never adopted.
func NewDurableLedger(ctx context.Context,store *SQLiteCheckpointStore,c LedgerConfig,generation string)(*DurableLedger,error){
 if store==nil||store.db==nil{return nil,ErrCheckpointStore}
 return newDurableLedger(ctx,store,c,generation,time.Now)
}

func newDurableLedger(ctx context.Context,store durableStore,c LedgerConfig,generation string,clock func()time.Time)(*DurableLedger,error){
 if ctx==nil||ctx.Err()!=nil||store==nil||!validText(generation){return nil,ErrCheckpointStore}
 l,err:=newLedger(c,clock);if err!=nil{return nil,err}
 cp,err:=l.Checkpoint(generation);if err!=nil{return nil,err}
 raw,err:=EncodeCheckpoint(cp);if err!=nil{return nil,err}
 rev,err:=store.saveBound(ctx,0,cp,nil)
 if err!=nil{return nil,fmt.Errorf("%w: %w",ErrDurableHalted,err)}
 if rev!=1||ctx.Err()!=nil{return nil,ErrDurableHalted}
 return &DurableLedger{ledger:l,store:store,generation:generation,revision:rev,acknowledged:raw,clock:clock,lastObserved:l.lastNow},nil
}

// Called only under d.mu. The candidate owns all mutable accounting maps;
// nested SDK maps and the baseline are immutable within Ledger methods.
func(d *DurableLedger)candidate()*Ledger{
 l:=d.ledger
 return &Ledger{hosts:maps.Clone(l.hosts),agents:maps.Clone(l.agents),pools:maps.Clone(l.pools),
 records:maps.Clone(l.records),lifecycles:maps.Clone(l.lifecycles),maxAge:l.maxAge,
 baseline:l.baseline,lastNow:l.lastNow,now:d.observe}
}

// Preserve the clock high-water mark even when a candidate is rejected.
// A rejected operation must not publish a new accounting snapshot.
func(d *DurableLedger)observe()time.Time{
 now:=d.clock()
 if now.IsZero()||now.Before(d.lastObserved){return time.Time{}}
 d.lastObserved=now
 return now
}

func(d *DurableLedger)usable(ctx context.Context)error{
 if d.halted{return ErrDurableHalted}
 if d.ledger==nil||d.store==nil||d.clock==nil||d.revision<=0{return ErrLedgerInvalid}
 if ctx==nil{return ErrLedgerInvalid}
 return ctx.Err()
}

func(d *DurableLedger)halt(err error)error{
 d.halted=true
 if err==nil{return ErrDurableHalted}
 return fmt.Errorf("%w: %w",ErrDurableHalted,err)
}

// Verify the exact acknowledged snapshot before returning an idempotent
// replay or inspection. This is not a multi-controller ownership protocol.
func(d *DurableLedger)verify(ctx context.Context)(StoredCheckpoint,error){
 got,err:=d.store.Load(ctx)
 if err!=nil{return StoredCheckpoint{},d.halt(err)}
 raw,err:=EncodeCheckpoint(got.Checkpoint)
 if err!=nil||got.Revision!=d.revision||!bytes.Equal(raw,d.acknowledged)||ctx.Err()!=nil{
  return StoredCheckpoint{},d.halt(ErrCheckpointCAS)
 }
 return got,nil
}

func(d *DurableLedger)publish(ctx context.Context,candidate *Ledger)error{
 if d.revision==math.MaxInt64{return d.halt(ErrCheckpointStore)}
 cp,err:=candidate.Checkpoint(d.generation);if err!=nil{return d.halt(err)}
 raw,err:=EncodeCheckpoint(cp);if err!=nil{return d.halt(err)}
 // No memory publication until the exact predecessor CAS succeeds.
 rev,err:=d.store.saveBound(ctx,d.revision,cp,d.acknowledged)
 if err!=nil{return d.halt(err)}
 if rev!=d.revision+1||ctx.Err()!=nil{return d.halt(ErrCheckpointStore)}
 d.ledger=candidate
 d.revision=rev
 d.acknowledged=raw
 return nil
}

func(d *DurableLedger)Reserve(ctx context.Context,r ReserveRequest)(ReserveResult,error){
 if d==nil{return ReserveResult{},ErrLedgerInvalid}
 d.mu.Lock();defer d.mu.Unlock()
 if err:=d.usable(ctx);err!=nil{return ReserveResult{},err}
 candidate:=d.candidate()
 result,err:=candidate.Reserve(r);if err!=nil{return ReserveResult{},err}
 if result.Replay{
  if _,err:=d.verify(ctx);err!=nil{return ReserveResult{},err}
  return result,nil
 }
 if err:=d.publish(ctx,candidate);err!=nil{return ReserveResult{},err}
 return result,nil
}

func(d *DurableLedger)AdvanceLifecycle(ctx context.Context,u LifecycleUpdate)(Lifecycle,error){
 if d==nil{return Lifecycle{},ErrLedgerInvalid}
 d.mu.Lock();defer d.mu.Unlock()
 if err:=d.usable(ctx);err!=nil{return Lifecycle{},err}
 candidate:=d.candidate()
 result,err:=candidate.AdvanceLifecycle(u);if err!=nil{return Lifecycle{},err}
 if err:=d.publish(ctx,candidate);err!=nil{return Lifecycle{},err}
 return result,nil
}

// CommittedCheckpoint is a verified inspection copy, not a recovery API.
func(d *DurableLedger)CommittedCheckpoint(ctx context.Context)(StoredCheckpoint,error){
 if d==nil{return StoredCheckpoint{},ErrLedgerInvalid}
 d.mu.Lock();defer d.mu.Unlock()
 if err:=d.usable(ctx);err!=nil{return StoredCheckpoint{},err}
 return d.verify(ctx)
}
