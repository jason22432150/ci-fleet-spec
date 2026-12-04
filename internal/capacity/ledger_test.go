package capacity

import (
	"errors"
	"fmt"
	"math"
	"sync"
	"testing"
	"time"
)

func ledgerFixture()(LedgerConfig,time.Time){
	r:=fixture()
	b:=r.Agents[0];b.ID="mac-b"
	return LedgerConfig{Hosts:r.Hosts,Agents:append(r.Agents,b),MaxAge:r.MaxAge,
		Pools:[]Pool{
			{ID:"pool-a",Profile:r.Profile,RepositoryTrustVerified:true,Remaining:4,Verified:true,ObservedAt:r.Now},
			{ID:"pool-b",Profile:r.Profile,RepositoryTrustVerified:true,Remaining:4,Verified:true,ObservedAt:r.Now},
		}},r.Now
}

func TestLedgerAdmission(t *testing.T){
	c,now:=ledgerFixture()
	l,err:=newLedger(c,func()time.Time{return now});if err!=nil{t.Fatal(err)}
	first:=ReserveRequest{"request-a","pool-a","mac-a",3}
	got,err:=l.Reserve(first)
	if err!=nil||got.Replay||got.Reservation.Request!=first||got.Reservation.HostID!="host-a"||
		got.Reservation.RepositoryID!=7||got.Reservation.PerRunner!=c.Pools[0].Profile.PerRunner||!got.Reservation.CreatedAt.Equal(now){
		t.Fatal("initial reservation",got,err)
	}
	replay,err:=l.Reserve(first)
	if err!=nil||!replay.Replay||replay.Reservation!=got.Reservation{t.Fatal("idempotency")}
	changed:=first;changed.Count=1
	if _,err:=l.Reserve(changed);!errors.Is(err,ErrReservationConflict){t.Fatal("conflicting count")}
	changed=first;changed.PoolID="pool-b"
	if _,err:=l.Reserve(changed);!errors.Is(err,ErrReservationConflict){t.Fatal("conflicting pool")}
	changed=first;changed.AgentID="mac-b"
	if _,err:=l.Reserve(changed);!errors.Is(err,ErrReservationConflict){t.Fatal("conflicting agent")}
	second:=ReserveRequest{"request-b","pool-b","mac-b",2}
	if _,err:=l.Reserve(second);!errors.Is(err,ErrReservationUnavailable){t.Fatal("oversubscription accepted")}
	// Failed all-or-nothing requests did not consume the final slot or ID.
	second.Count=1
	if result,err:=l.Reserve(second);err!=nil||result.Replay{t.Fatal("remaining slot unavailable",err)}
	if _,err:=l.Reserve(ReserveRequest{"request-c","pool-b","mac-b",1});!errors.Is(err,ErrReservationUnavailable){t.Fatal("host oversubscribed")}
	if len(l.records)!=2||l.hosts["host-a"].Budget.Slots!=0||l.agents["mac-a"].Budget.Slots!=1||
		l.agents["mac-b"].Budget.Slots!=3||l.pools["pool-a"].Remaining!=1||l.pools["pool-b"].Remaining!=3{
		t.Fatal("ledger deductions mismatch")
	}
	if c.Hosts[0].Budget.Slots!=4||c.Agents[0].Budget.Slots!=4||c.Pools[0].Remaining!=4{t.Fatal("input mutated")}
}

func TestLedgerConcurrent(t *testing.T){
	for _,name:=range []string{"shared host and pools","same agent different pools","same pool different hosts","same id"}{t.Run(name,func(t *testing.T){
		c,now:=ledgerFixture()
		if name=="same pool different hosts"{
			h:=c.Hosts[0];h.ID="host-b";c.Hosts=append(c.Hosts,h);c.Agents[1].HostID=h.ID
		}
		l,err:=newLedger(c,func()time.Time{return now});if err!=nil{t.Fatal(err)}
		type outcome struct{result ReserveResult;err error}
		out:=make(chan outcome,32)
		start:=make(chan struct{});var wg sync.WaitGroup
		for i:=0;i<32;i++{
			wg.Add(1);go func(i int){
				defer wg.Done();<-start
				r:=ReserveRequest{fmt.Sprintf("request-%d",i),"pool-a","mac-a",1}
				if i%2==1&&name!="same id"{
					r.PoolID="pool-b";r.AgentID="mac-b"
					if name=="same agent different pools"{r.AgentID="mac-a"}
					if name=="same pool different hosts"{r.PoolID="pool-a"}
				}
				if name=="same id"{r.ID="same-request"}
				res,err:=l.Reserve(r);out<-outcome{res,err}
			}(i)
		}
		close(start);wg.Wait();close(out)
		fresh,replays:=0,0
		for v:=range out{
			if v.err!=nil{if !errors.Is(v.err,ErrReservationUnavailable){t.Fatal(v.err)};continue}
			if v.result.Replay{replays++}else{fresh++}
		}
		want,repeat:=4,0
		if name=="same id"{want,repeat=1,31}
		if fresh!=want||replays!=repeat||len(l.records)!=want{t.Fatalf("fresh=%d replay=%d",fresh,replays)}
	})}
}

func TestLedgerRejections(t *testing.T){
	for _,tc:=range []struct{name string;edit func(*LedgerConfig);invalid bool}{
		{"duplicate host",func(c *LedgerConfig){c.Hosts=append(c.Hosts,c.Hosts[0])},true},
		{"duplicate agent",func(c *LedgerConfig){c.Agents=append(c.Agents,c.Agents[0])},true},
		{"duplicate pool",func(c *LedgerConfig){c.Pools=append(c.Pools,c.Pools[0])},true},
		{"unknown agent host",func(c *LedgerConfig){c.Agents[0].HostID="missing"},true},
		{"missing trust",func(c *LedgerConfig){c.Pools[0].RepositoryTrustVerified=false},true},
		{"unverified pool",func(c *LedgerConfig){c.Pools[0].Verified=false},true},
		{"negative pool",func(c *LedgerConfig){c.Pools[0].Remaining=-1},true},
		{"zero demand",func(c *LedgerConfig){c.Pools[0].Profile.PerRunner.CPU=0},true},
		{"invalid max age",func(c *LedgerConfig){c.MaxAge=time.Hour},true},
		{"stale pool",func(c *LedgerConfig){c.Pools[0].ObservedAt=c.Pools[0].ObservedAt.Add(-time.Hour)},false},
		{"future pool",func(c *LedgerConfig){c.Pools[0].ObservedAt=c.Pools[0].ObservedAt.Add(time.Hour)},false},
		{"zero pool timestamp",func(c *LedgerConfig){c.Pools[0].ObservedAt=time.Time{}},false},
		{"empty pool",func(c *LedgerConfig){c.Pools[0].Remaining=0},false},
		{"stale host",func(c *LedgerConfig){c.Hosts[0].Budget.ObservedAt=c.Hosts[0].Budget.ObservedAt.Add(-time.Hour)},false},
		{"offline agent",func(c *LedgerConfig){c.Agents[0].Online=false},false},
		{"draining agent",func(c *LedgerConfig){c.Agents[0].Draining=true},false},
		{"scope mismatch",func(c *LedgerConfig){c.Agents[0].RepositoryID++},false},
		{"sdk mismatch",func(c *LedgerConfig){c.Agents[0].SDKs=map[string]string{"xcode":"99"}},false},
		{"architecture mismatch",func(c *LedgerConfig){c.Agents[0].Platform.Arch="amd64"},false},
		{"disk exhausted",func(c *LedgerConfig){c.Hosts[0].Budget.Resources.Disk=0},false},
	}{t.Run(tc.name,func(t *testing.T){
		c,now:=ledgerFixture();tc.edit(&c)
		l,err:=newLedger(c,func()time.Time{return now})
		if tc.invalid{if !errors.Is(err,ErrLedgerInvalid)||l!=nil{t.Fatal("invalid inventory accepted")};return}
		if err!=nil{t.Fatal(err)}
		if _,err:=l.Reserve(ReserveRequest{"request","pool-a","mac-a",1});!errors.Is(err,ErrReservationUnavailable)||len(l.records)!=0{t.Fatal("unsafe allocation")}
	})}
}

func TestLedgerFreshnessAndCopies(t *testing.T){
	c,now:=ledgerFixture()
	l,err:=newLedger(c,func()time.Time{return now});if err!=nil{t.Fatal(err)}
	// Change caller-owned maps and structs after initialization.
	c.Agents[0].SDKs["xcode"]="changed";c.Pools[0].Profile.SDKs["xcode"]="different"
	c.Hosts[0].Budget.Slots=0;c.Agents[0].Online=false;c.Pools[0].Remaining=0
	r:=ReserveRequest{"first","pool-a","mac-a",1}
	if _,err:=l.Reserve(r);err!=nil{t.Fatal("snapshot aliased caller",err)}
	now=now.Add(-time.Second)
	if _,err:=l.Reserve(ReserveRequest{"backward","pool-a","mac-a",1});!errors.Is(err,ErrLedgerInvalid){t.Fatal("clock rollback accepted")}
	now=now.Add(time.Minute+2*time.Second)
	if _,err:=l.Reserve(ReserveRequest{"stale","pool-a","mac-a",1});!errors.Is(err,ErrReservationUnavailable){t.Fatal("stale budget accepted")}
	if res,err:=l.Reserve(r);err!=nil||!res.Replay{t.Fatal("historical replay missing")}
	if len(l.records)!=1||l.hosts["host-a"].Budget.Slots!=3{t.Fatal("expiry/replay released or consumed capacity")}
}

func TestLedgerInvalidRequests(t *testing.T){
	c,now:=ledgerFixture();l,err:=newLedger(c,func()time.Time{return now});if err!=nil{t.Fatal(err)}
	for _,r:=range []ReserveRequest{{"","pool-a","mac-a",1},{"id","","mac-a",1},{"id","pool-a","",1},
		{"id","pool-a","mac-a",0},{"id","pool-a","mac-a",-1},{"id","missing","mac-a",1},{"id","pool-a","missing",1}}{
		if _,err:=l.Reserve(r);err==nil{t.Fatal("invalid request accepted")}
	}
	var zero Ledger
	if _,err:=zero.Reserve(ReserveRequest{"id","pool-a","mac-a",1});err==nil{t.Fatal("zero ledger")}
	var nilLedger *Ledger
	if _,err:=nilLedger.Reserve(ReserveRequest{"id","pool-a","mac-a",1});err==nil{t.Fatal("nil ledger")}
	if len(l.records)!=0{t.Fatal("invalid request recorded")}
}

func TestLedgerArithmetic(t *testing.T){
	c,now:=ledgerFixture()
	b:=Budget{Resources:Resources{math.MaxInt64,math.MaxInt64,math.MaxInt64},Slots:math.MaxInt64,Verified:true,ObservedAt:now}
	c.Hosts[0].Budget=b;c.Agents[0].Budget=b;c.Agents[1].Budget=b
	for i:=range c.Pools{c.Pools[i].Profile.PerRunner=Resources{1,1,1};c.Pools[i].Remaining=math.MaxInt64}
	l,err:=newLedger(c,func()time.Time{return now});if err!=nil{t.Fatal(err)}
	if _,err:=l.Reserve(ReserveRequest{"large","pool-a","mac-a",math.MaxInt64});err!=nil{t.Fatal(err)}
	if _,err:=l.Reserve(ReserveRequest{"overflow","pool-b","mac-b",1});!errors.Is(err,ErrReservationUnavailable){t.Fatal("overflow accepted")}
	if l.hosts["host-a"].Budget.Resources!=(Resources{})||l.hosts["host-a"].Budget.Slots!=0{t.Fatal("incorrect arithmetic")}
}
