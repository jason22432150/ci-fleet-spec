package controller

import (
 "context"
 "database/sql"
 "errors"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/capacity"
 "github.com/jason22432150/ci-fleet-spec/internal/management"
 "github.com/jason22432150/ci-fleet-spec/internal/routing"
)

// fixedCapacityFixture is synthetic accounting only, never host inventory.
func fixedCapacityFixture(now time.Time)capacity.LedgerConfig{
 p:=routing.Platform{OS:"macos",Arch:"arm64"}
 b:=capacity.Budget{Resources:capacity.Resources{CPU:8000,Memory:16384,Disk:65536},Slots:4,Verified:true,ObservedAt:now}
 a:=capacity.Agent{ID:"fixture-agent-a",HostID:"fixture-host",Platform:p,OSVersion:"15",Provider:"native",RepositoryID:7,Online:true,ProviderReady:true,PowerAllowed:true,Budget:b}
 peer:=a;peer.ID="fixture-agent-b"
 profile:=capacity.Profile{RepositoryID:7,Platform:p,OSVersion:"15",PerRunner:capacity.Resources{CPU:2000,Memory:4096,Disk:16384}}
 return capacity.LedgerConfig{Hosts:[]capacity.Host{{ID:"fixture-host",Budget:b}},Agents:[]capacity.Agent{a,peer},Pools:[]capacity.Pool{
 {ID:"fixture-pool-a",Profile:profile,RepositoryTrustVerified:true,Remaining:4,Verified:true,ObservedAt:now},
 {ID:"fixture-pool-b",Profile:profile,RepositoryTrustVerified:true,Remaining:4,Verified:true,ObservedAt:now},
 },MaxAge:time.Minute}
}

const fixtureGeneration="controller-capacity-fixture-v1"

// initializeCapacityFixture performs one fixed synthetic accounting sequence
// in the fresh workspace database. No caller-provided inventory, reservation
// interface, provider, real repository access or live authority is exposed.
func initializeCapacityFixture(ctx context.Context,db *sql.DB)(*capacity.DurableLedger,error){
 store,err:=capacity.OpenSQLiteCheckpointStore(ctx,db);if err!=nil{return nil,ErrFixture}
 ledger,err:=capacity.NewDurableLedger(ctx,store,fixedCapacityFixture(time.Now()),fixtureGeneration);if err!=nil{return nil,ErrFixture}
 first:=capacity.ReserveRequest{ID:"fixture-request-a",PoolID:"fixture-pool-a",AgentID:"fixture-agent-a",Count:3}
 result,err:=ledger.Reserve(ctx,first);if err!=nil||result.Replay{return nil,ErrFixture}
 replay,err:=ledger.Reserve(ctx,first);if err!=nil||!replay.Replay{return nil,ErrFixture}
 second:=capacity.ReserveRequest{ID:"fixture-request-b",PoolID:"fixture-pool-b",AgentID:"fixture-agent-b",Count:2}
 if _,err=ledger.Reserve(ctx,second);!errors.Is(err,capacity.ErrReservationUnavailable){return nil,ErrFixture}
 second.Count=1
 result,err=ledger.Reserve(ctx,second);if err!=nil||result.Replay{return nil,ErrFixture}
 return ledger,nil
}

// Read the acknowledged checkpoint via the existing aggregate-only status
// contract. No new authority, raw identity or checkpoint is exported.
func capacityFixtureStatus(ctx context.Context,l *capacity.DurableLedger)(management.Status,error){
 cp,err:=l.CommittedCheckpoint(ctx);if err!=nil{return management.Status{},ErrFixture}
 raw,err:=capacity.EncodeCheckpoint(cp.Checkpoint);if err!=nil{return management.Status{},ErrFixture}
 s,err:=management.InspectStatus(raw,cp.Revision,fixtureGeneration,time.Now())
 if err!=nil||s.Revision!=3||s.HistoricalHosts!=1||s.HistoricalAgents!=2||s.HistoricalPools!=2||s.ReservationRecords!=2||s.Lifecycle.Reserved!=2||s.LiveStatusKnown||s.AdmissionAllowed||s.ReleaseAllowed||s.CleanupAllowed{return management.Status{},ErrFixture}
 return s,nil
}
