package capacity

import (
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/jason22432150/ci-fleet-spec/internal/routing"
)

func fixture() Request{
	now:=time.Date(2026,12,4,0,0,0,0,time.UTC)
	p:=routing.Platform{OS:"macos",Arch:"arm64"}
	budget:=Budget{Resources:Resources{CPU:8000,Memory:16384,Disk:65536},Slots:4,Verified:true,ObservedAt:now}
	agent:=Agent{ID:"mac-a",HostID:"host-a",Platform:p,OSVersion:"15",SDKs:map[string]string{"xcode":"16.4"},
		Provider:"native",RepositoryID:7,Online:true,ProviderReady:true,PowerAllowed:true,Budget:budget}
	return Request{Profile:Profile{RepositoryID:7,Platform:p,OSVersion:"15",SDKs:map[string]string{"xcode":"16.4"},
		PerRunner:Resources{CPU:2000,Memory:4096,Disk:16384}},RepositoryTrustVerified:true,
		PoolBudgetVerified:true,PoolRemaining:8,Now:now,MaxAge:time.Minute,
		Hosts:[]Host{{ID:"host-a",Budget:budget}},Agents:[]Agent{agent}}
}

func TestEstimateFilters(t *testing.T){
	for _,tc:=range []struct{name string; edit func(*Request);want int64;reason string;invalid bool}{
		{"valid",nil,4,"planned",false},
		{"unknown host",func(r *Request){r.Agents[0].HostID="missing"},0,"host_unknown",false},
		{"stale host",func(r *Request){r.Hosts[0].Budget.ObservedAt=r.Now.Add(-2*time.Minute)},0,"host_budget_unverified",false},
		{"future host",func(r *Request){r.Hosts[0].Budget.ObservedAt=r.Now.Add(time.Second)},0,"host_budget_unverified",false},
		{"unknown host budget",func(r *Request){r.Hosts[0].Budget.Verified=false},0,"host_budget_unverified",false},
		{"negative host budget",func(r *Request){r.Hosts[0].Budget.Resources.CPU=-1},0,"host_budget_unverified",false},
		{"offline",func(r *Request){r.Agents[0].Online=false},0,"agent_offline",false},
		{"draining",func(r *Request){r.Agents[0].Draining=true},0,"agent_draining",false},
		{"unready",func(r *Request){r.Agents[0].ProviderReady=false},0,"provider_unready",false},
		{"unsupported provider",func(r *Request){r.Agents[0].Provider="vm"},0,"provider_unready",false},
		{"power blocked",func(r *Request){r.Agents[0].PowerAllowed=false},0,"power_policy_blocked",false},
		{"repository mismatch",func(r *Request){r.Agents[0].RepositoryID++},0,"repository_scope_mismatch",false},
		{"architecture mismatch",func(r *Request){r.Agents[0].Platform.Arch="amd64"},0,"platform_mismatch",false},
		{"os mismatch",func(r *Request){r.Agents[0].Platform.OS="linux"},0,"platform_mismatch",false},
		{"os version mismatch",func(r *Request){r.Agents[0].OSVersion="26"},0,"platform_mismatch",false},
		{"sdk mismatch",func(r *Request){r.Agents[0].SDKs["xcode"]="17"},0,"sdk_mismatch",false},
		{"missing sdk",func(r *Request){r.Agents[0].SDKs=nil},0,"sdk_mismatch",false},
		{"stale agent",func(r *Request){r.Agents[0].Budget.ObservedAt=r.Now.Add(-time.Minute-time.Nanosecond)},0,"agent_budget_unverified",false},
		{"age boundary",func(r *Request){r.Agents[0].Budget.ObservedAt=r.Now.Add(-time.Minute)},4,"planned",false},
		{"unknown agent",func(r *Request){r.Agents[0].Budget.Verified=false},0,"agent_budget_unverified",false},
		{"disk exhausted",func(r *Request){r.Hosts[0].Budget.Resources.Disk=100},0,"capacity_exhausted",false},
		{"cpu limit",func(r *Request){r.Agents[0].Budget.Resources.CPU=3999},1,"planned",false},
		{"memory limit",func(r *Request){r.Hosts[0].Budget.Resources.Memory=9000},2,"planned",false},
		{"agent slots limit",func(r *Request){r.Agents[0].Budget.Slots=1},1,"planned",false},
		{"host slots limit",func(r *Request){r.Hosts[0].Budget.Slots=1},1,"planned",false},
		{"pool slots limit",func(r *Request){r.PoolRemaining=2},2,"planned",false},
		{"pool exhausted",func(r *Request){r.PoolRemaining=0},0,"shared_host_or_pool_exhausted",false},
		{"trust missing",func(r *Request){r.RepositoryTrustVerified=false},0,"",true},
		{"unknown pool",func(r *Request){r.PoolBudgetVerified=false},0,"",true},
		{"negative pool",func(r *Request){r.PoolRemaining=-1},0,"",true},
		{"zero demand",func(r *Request){r.Profile.PerRunner.CPU=0},0,"",true},
		{"negative demand",func(r *Request){r.Profile.PerRunner.Disk=-1},0,"",true},
		{"unknown platform",func(r *Request){r.Profile.Platform.Arch="unknown"},0,"",true},
		{"missing sdk version",func(r *Request){r.Profile.SDKs["xcode"]=""},0,"",true},
		{"invalid freshness",func(r *Request){r.MaxAge=time.Hour},0,"",true},
		{"duplicate host",func(r *Request){r.Hosts=append(r.Hosts,r.Hosts[0])},0,"",true},
		{"duplicate agent",func(r *Request){r.Agents=append(r.Agents,r.Agents[0])},0,"",true},
		{"missing host id",func(r *Request){r.Agents[0].HostID=""},0,"",true},
	}{t.Run(tc.name,func(t *testing.T){
		r:=fixture()
		if tc.edit!=nil{tc.edit(&r)}
		got,err:=Estimate(r)
		if tc.invalid{if err==nil||got.Total!=0||len(got.Candidates)!=0{t.Fatal("invalid input accepted")};return}
		if err!=nil||got.Total!=tc.want||len(got.Candidates)!=1||
			got.Candidates[0].Reason!=tc.reason||got.Candidates[0].Planned!=tc.want{t.Fatalf("unexpected plan: %+v, %v",got,err)}
	})}
}

func TestEstimateSharedCapacity(t *testing.T){
	for _,tc:=range []struct{name string; separate bool; priority bool; pool int64; bSlots int64; a,b int64}{
		{"shared host tie",false,false,8,4,4,0},
		{"priority before capacity",false,true,8,2,2,2},
		{"capacity before ID",false,false,8,2,4,0},
		{"separate hosts",true,false,8,4,4,4},
		{"pool shared across hosts",true,true,5,4,1,4},
	}{t.Run(tc.name,func(t *testing.T){
		r:=fixture()
		b:=r.Agents[0];b.ID="mac-b";b.Budget.Slots=tc.bSlots
		if tc.separate{h:=r.Hosts[0];h.ID="host-b";r.Hosts=append(r.Hosts,h);b.HostID=h.ID}
		if tc.priority{b.Priority=1}
		r.Agents=append(r.Agents,b);r.PoolRemaining=tc.pool
		before:=append([]Host(nil),r.Hosts...)
		got,err:=Estimate(r)
		if err!=nil||got.Total!=tc.a+tc.b||len(got.Candidates)!=2||
			got.Candidates[0].Planned!=tc.a||got.Candidates[1].Planned!=tc.b{t.Fatalf("unexpected shared plan: %+v, %v",got,err)}
		if !reflect.DeepEqual(before,r.Hosts)||r.Agents[1].Budget.Slots!=tc.bSlots{t.Fatal("input mutated")}
		r.Agents[0],r.Agents[1]=r.Agents[1],r.Agents[0]
		again,err:=Estimate(r)
		if err!=nil||!reflect.DeepEqual(got,again){t.Fatal("input order changed plan")}
	})}
}

func TestEstimateResourceArithmetic(t *testing.T){
	r:=fixture()
	r.Profile.PerRunner=Resources{1,1,1}
	b:=Budget{Resources:Resources{math.MaxInt64,math.MaxInt64,math.MaxInt64},Slots:math.MaxInt64,Verified:true,ObservedAt:r.Now}
	r.Hosts[0].Budget=b;r.Agents[0].Budget=b;r.PoolRemaining=math.MaxInt64
	a:=r.Agents[0];a.ID="mac-b";r.Agents=append(r.Agents,a)
	got,err:=Estimate(r)
	if err!=nil||got.Total!=math.MaxInt64||got.Candidates[0].Planned!=math.MaxInt64||got.Candidates[1].Planned!=0{t.Fatal("overflow or double count")}
	r.Profile.PerRunner=Resources{math.MaxInt64,math.MaxInt64,math.MaxInt64}
	got,err=Estimate(r)
	if err!=nil||got.Total!=1{t.Fatal("large demand arithmetic")}
}
