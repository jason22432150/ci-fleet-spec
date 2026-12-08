// Hosted integration fixture generator. No production checkpoint, network,
// credentials, persistence or runner operations. Only canonical synthetic data.
package main

import (
 "fmt"
 "os"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/capacity"
 "github.com/jason22432150/ci-fleet-spec/internal/routing"
)

func main() {
 if os.Getenv("CI")!="true" || os.Getenv("GITHUB_ACTIONS")!="true" || len(os.Args)!=1 {
  fmt.Fprintln(os.Stderr,"hosted synthetic fixture only")
  os.Exit(2)
 }
 // Deliberately old UTC checkpoint: freshness must remain false at inspection.
 now:=time.Date(2020,1,2,3,4,5,123456789,time.UTC)
 platform:=routing.Platform{OS:"macos",Arch:"arm64"}
 need:=capacity.Resources{CPU:2000,Memory:4096,Disk:16384}
 budget:=capacity.Budget{Resources:capacity.Resources{CPU:8000,Memory:16384,Disk:65536},Slots:4,Verified:true,ObservedAt:now}
 agent:=capacity.Agent{ID:"synthetic-private-agent",HostID:"synthetic-private-host",Platform:platform,OSVersion:"15",SDKs:map[string]string{"xcode":"16.4"},Provider:"native",RepositoryID:7,Online:true,ProviderReady:true,PowerAllowed:true,Budget:budget}
 profile:=capacity.Profile{RepositoryID:7,Platform:platform,OSVersion:"15",SDKs:map[string]string{"xcode":"16.4"},PerRunner:need}
 checkpoint:=capacity.Checkpoint{Version:1,Generation:"synthetic-private-generation",LastNow:now,
 Baseline:capacity.LedgerConfig{MaxAge:time.Minute,Hosts:[]capacity.Host{{ID:"synthetic-private-host",Budget:budget}},Agents:[]capacity.Agent{agent},
 Pools:[]capacity.Pool{{ID:"synthetic-private-pool",Profile:profile,RepositoryTrustVerified:true,Remaining:4,Verified:true,ObservedAt:now}}},
 Entries:[]capacity.CheckpointEntry{{Reservation:capacity.Reservation{Request:capacity.ReserveRequest{ID:"synthetic-private-reservation",PoolID:"synthetic-private-pool",AgentID:"synthetic-private-agent",Count:2},
 HostID:"synthetic-private-host",RepositoryID:7,PerRunner:need,CreatedAt:now},Lifecycle:capacity.Lifecycle{State:capacity.Busy,Revision:4,UpdatedAt:now}}}}
 raw,err:=capacity.EncodeCheckpoint(checkpoint)
 if err!=nil {fmt.Fprintln(os.Stderr,"synthetic checkpoint unavailable");os.Exit(1)}
 n,err:=os.Stdout.Write(raw)
 if err!=nil||n!=len(raw){fmt.Fprintln(os.Stderr,"synthetic checkpoint output unavailable");os.Exit(1)}
}
