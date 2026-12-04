package management

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "io"
 "net"
 "net/http"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/capacity"
)

var ErrOfflineClient=errors.New("offline management request unavailable")
const maxOfflineResponse=64<<10

type OfflineHealth struct{
 SchemaVersion int `json:"schema_version"`
 HandlerAvailable bool `json:"handler_available"`
 LiveStatusKnown bool `json:"live_status_known"`
 ControllerReady bool `json:"controller_ready"`
 AdmissionAllowed bool `json:"admission_allowed"`
}

// OfflineClient is bound to a specific in-process disposable server.
// No caller-provided URLs, proxy, redirect, cookie jar or browser bridge.
// This is not a remote management client or OS-authenticated IPC.
type OfflineClient struct{
 server *OfflineServer
 token string
 http *http.Client
}

// NewOfflineClient keeps the token only in memory. The caller must not
// log the client, token or request headers. Loopback plaintext does not
// authenticate the peer process; port reuse cannot be excluded by a
// Serve-loop check alone.
func NewOfflineClient(server *OfflineServer,token string)(*OfflineClient,error){
 if server==nil||server.server==nil||server.done==nil||!validAuthority(server.authority)||!validToken(token){return nil,ErrOfflineClient}
 select{case <-server.done:return nil,ErrOfflineClient;default:}
 dialer:=&net.Dialer{Timeout:2*time.Second}
 transport:=&http.Transport{
  Proxy:nil,DisableKeepAlives:true,DisableCompression:true,
  MaxResponseHeaderBytes:8<<10,ResponseHeaderTimeout:3*time.Second,
  MaxConnsPerHost:16,
  DialContext:func(ctx context.Context,network,address string)(net.Conn,error){
   if network!="tcp"||address!=server.authority{return nil,ErrOfflineClient}
   select{case <-server.done:return nil,ErrOfflineClient;default:}
   return dialer.DialContext(ctx,"tcp4",address)
  },
 }
 return &OfflineClient{server:server,token:token,http:&http.Client{
  Transport:transport,Timeout:5*time.Second,
  CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse},
 }},nil
}

// get never returns underlying transport errors or unvalidated bodies.
func(c *OfflineClient)get(ctx context.Context,path string)([]byte,error){
 if c==nil||c.server==nil||c.http==nil||ctx==nil||ctx.Err()!=nil{return nil,ErrOfflineClient}
 if path!="/api/v1/status"&&path!="/api/v1/health"{return nil,ErrOfflineClient}
 select{case <-c.server.done:return nil,ErrOfflineClient;default:}
 r,err:=http.NewRequestWithContext(ctx,http.MethodGet,"http://"+c.server.authority+path,nil)
 if err!=nil{return nil,ErrOfflineClient}
 r.Header.Set("Authorization","Bearer "+c.token)
 r.Header.Set("Accept","application/json")
 resp,err:=c.http.Do(r)
 if err!=nil{return nil,ErrOfflineClient}
 defer resp.Body.Close()
 if resp.StatusCode!=http.StatusOK||resp.Header.Get("Content-Type")!="application/json; charset=utf-8"||
  resp.Header.Get("Cache-Control")!="no-store"||resp.Header.Get("X-Content-Type-Options")!="nosniff"||
  len(resp.Header.Values("Content-Encoding"))!=0||len(resp.Header.Values("Set-Cookie"))!=0||
  len(resp.Header.Values("Location"))!=0||resp.ContentLength>maxOfflineResponse{return nil,ErrOfflineClient}
 raw,err:=io.ReadAll(io.LimitReader(resp.Body,maxOfflineResponse+1))
 if err!=nil||len(raw)>maxOfflineResponse||ctx.Err()!=nil{return nil,ErrOfflineClient}
 select{case <-c.server.done:return nil,ErrOfflineClient;default:}
 return raw,nil
}

// The server emits exact json.Marshal bytes plus a newline. Re-encoding
// rejects missing/duplicate/unknown fields, alternate field ordering,
// case-insensitive names, nulls and trailing data. No arbitrary JSON
// extensions are accepted at this versioned native boundary.
func exactResponse(raw []byte,out any)bool{
 if len(raw)==0||len(raw)>maxOfflineResponse||json.Unmarshal(raw,out)!=nil{return false}
 canonical,err:=json.Marshal(out)
 return err==nil&&bytes.Equal(raw,append(canonical,'\n'))
}

func validHistoricalStatus(s Status)bool{
 if s.SchemaVersion!=1||s.Source!="offline_checkpoint"||s.Relation!=capacity.RecoveryUnanchored||
  s.LiveStatusKnown||s.AdmissionAllowed||s.ReleaseAllowed||s.CleanupAllowed||
  s.CheckpointAt.IsZero()||s.InspectedAt.IsZero()||s.CheckpointAt.After(s.InspectedAt)||
  s.CheckpointAt.Location()!=time.UTC||s.InspectedAt.Location()!=time.UTC{return false}
 for _,n:=range []int{s.HistoricalHosts,s.HistoricalAgents,s.HistoricalPools}{
  if n<0||n>4096{return false}
 }
 counts:=[]int{s.Lifecycle.Reserved,s.Lifecycle.Provisioning,s.Lifecycle.Ready,s.Lifecycle.Busy,s.Lifecycle.Cleaning,s.Lifecycle.Quarantined,s.Lifecycle.Released}
 mins:=[]int{1,2,3,4,2,2,3};maxs:=[]int{1,2,3,4,5,6,7}
 total,minRev,maxRev:=0,1,1
 for i,n:=range counts{
  if n<0||n>65536{return false}
  total+=n;minRev+=n*mins[i];maxRev+=n*maxs[i]
 }
 return total<=65536&&total==s.ReservationRecords&&s.Revision>=int64(minRev)&&s.Revision<=int64(maxRev)&&
  (total==0||(s.HistoricalHosts>0&&s.HistoricalAgents>0&&s.HistoricalPools>0))
}

func(c *OfflineClient)Status(ctx context.Context)(Status,error){
 raw,err:=c.get(ctx,"/api/v1/status")
 var s Status
 if err!=nil||!exactResponse(raw,&s)||!validHistoricalStatus(s){return Status{},ErrOfflineClient}
 return s,nil
}

func(c *OfflineClient)Health(ctx context.Context)(OfflineHealth,error){
 raw,err:=c.get(ctx,"/api/v1/health")
 var h OfflineHealth
 if err!=nil||!exactResponse(raw,&h)||h!=(OfflineHealth{SchemaVersion:1,HandlerAvailable:true}){return OfflineHealth{},ErrOfflineClient}
 return h,nil
}
