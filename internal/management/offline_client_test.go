package management

import (
 "context"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "sync"
 "testing"
 "time"
 "sync/atomic"

 "github.com/jason22432150/ci-fleet-spec/internal/capacity"
)

func TestOfflineClientSession(t *testing.T){
 ctx:=context.Background()
 s,token:=transportFixture(t,ctx)
 c,err:=NewOfflineClient(s,token);if err!=nil{t.Fatal(err)}
 status,err:=c.Status(ctx)
 if err!=nil||status.Lifecycle.Busy!=1||status.ReservationRecords!=1||status.LiveStatusKnown||
 status.AdmissionAllowed||status.ReleaseAllowed||status.CleanupAllowed{t.Fatal("unsafe status",err)}
 health,err:=c.Health(ctx)
 if err!=nil||health!=(OfflineHealth{SchemaVersion:1,HandlerAvailable:true}){t.Fatal("unsafe health",err)}
 bad,err:=NewOfflineClient(s,strings.Repeat("cd",32));if err!=nil{t.Fatal(err)}
 if got,err:=bad.Status(ctx);err!=ErrOfflineClient||got!=(Status{}){t.Fatal("wrong token accepted")}
 cancelled,cancel:=context.WithCancel(ctx);cancel()
 if got,err:=c.Status(cancelled);err!=ErrOfflineClient||got!=(Status{}){t.Fatal("cancelled request")}
 if _,err:=c.get(ctx,"/api/v1/unknown");err!=ErrOfflineClient{t.Fatal("unexpected path")}
 var wg sync.WaitGroup
 for i:=0;i<16;i++{
  wg.Add(1)
  go func(){defer wg.Done();if h,e:=c.Health(ctx);e!=nil||!h.HandlerAvailable{t.Error("concurrent read failed",e)}}()
 }
 wg.Wait()
 if err:=s.Shutdown(ctx);err!=nil{t.Fatal(err)}
 if got,err:=c.Status(ctx);err!=ErrOfflineClient||got!=(Status{}){t.Fatal("closed session accepted")}
 if got,err:=NewOfflineClient(s,token);err!=ErrOfflineClient||got!=nil{t.Fatal("closed server accepted")}
}

func clientTestStatus(t *testing.T)Status{
 t.Helper()
 raw,now,rev:=statusFixture(t,capacity.Busy,4)
 s,err:=InspectStatus(raw,rev,"private-generation",now);if err!=nil{t.Fatal(err)}
 return s
}

func clientTestJSON(t *testing.T,s any)[]byte{
 t.Helper()
 raw,err:=json.Marshal(s);if err!=nil{t.Fatal(err)}
 return append(raw,'\n')
}

func TestOfflineClientResponseContract(t *testing.T){
 s:=clientTestStatus(t)
 raw:=clientTestJSON(t,s)
 var got Status
 if !exactResponse(raw,&got)||!validHistoricalStatus(got){t.Fatal("valid response denied")}
 for _,tc:=range []struct{name,body string}{
 {"missing field",strings.Replace(string(raw),`,"cleanup_allowed":false`,"",1)},
 {"duplicate field",strings.Replace(string(raw),`"schema_version":1`,`"schema_version":1,"schema_version":1`,1)},
 {"unknown field",strings.Replace(string(raw),`"schema_version":1`,`"schema_version":1,"secret":"private-value"`,1)},
 {"wrong case",strings.Replace(string(raw),"schema_version","SCHEMA_VERSION",1)},
 {"null bool",strings.Replace(string(raw),`"cleanup_allowed":false`,`"cleanup_allowed":null`,1)},
 {"trailing data",string(raw)+"{}"},
 {"extra whitespace"," "+string(raw)},
 }{t.Run(tc.name,func(t *testing.T){var out Status;if exactResponse([]byte(tc.body),&out){t.Fatal("invalid encoding accepted")}})}
 for _,tc:=range []struct{name string;mutate func(*Status)}{
 {"version",func(s *Status){s.SchemaVersion=2}},
 {"source",func(s *Status){s.Source="live"}},
 {"relation",func(s *Status){s.Relation="exact"}},
 {"live",func(s *Status){s.LiveStatusKnown=true}},
 {"admission",func(s *Status){s.AdmissionAllowed=true}},
 {"release",func(s *Status){s.ReleaseAllowed=true}},
 {"cleanup",func(s *Status){s.CleanupAllowed=true}},
 {"time",func(s *Status){s.CheckpointAt=s.InspectedAt.Add(time.Nanosecond)}},
 {"zero time",func(s *Status){s.CheckpointAt=time.Time{}}},
 {"non UTC",func(s *Status){s.CheckpointAt=s.CheckpointAt.In(time.FixedZone("other",3600))}},
 {"negative count",func(s *Status){s.Lifecycle.Busy=-1}},
 {"oversized count",func(s *Status){s.Lifecycle.Busy=65537}},
 {"sum mismatch",func(s *Status){s.ReservationRecords++}},
 {"revision too low",func(s *Status){s.Revision=2}},
 {"revision too high",func(s *Status){s.Revision=8}},
 {"missing host",func(s *Status){s.HistoricalHosts=0}},
 {"too many agents",func(s *Status){s.HistoricalAgents=4097}},
 }{t.Run(tc.name,func(t *testing.T){copy:=s;tc.mutate(&copy);if validHistoricalStatus(copy){t.Fatal("invalid status accepted")}})}
}

// Only test code may fabricate a server handle to exercise hostile
// protocol responses. No real user credential or remote network.
func clientTestPeer(t *testing.T,handler http.Handler)*OfflineClient{
 t.Helper()
 peer:=httptest.NewServer(handler)
 t.Cleanup(peer.Close)
 server:=&OfflineServer{authority:strings.TrimPrefix(peer.URL,"http://"),server:peer.Config,done:make(chan struct{})}
 c,err:=NewOfflineClient(server,strings.Repeat("ab",32));if err!=nil{t.Fatal(err)}
 return c
}

func TestOfflineClientRejectsPeer(t *testing.T){
 status:=clientTestStatus(t);raw:=clientTestJSON(t,status)
 var redirects atomic.Int32
 target:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){redirects.Add(1);w.WriteHeader(200)}))
 defer target.Close()
 for _,name:=range []string{"redirect","wrong type","missing no-store","missing nosniff","cookie","encoding","location","oversized","bad JSON","unsafe status","unsafe health","unauthorized"}{
  t.Run(name,func(t *testing.T){
   c:=clientTestPeer(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
    w.Header().Set("Content-Type","application/json; charset=utf-8")
    w.Header().Set("Cache-Control","no-store")
    w.Header().Set("X-Content-Type-Options","nosniff")
    body:=raw
    switch name{
    case "redirect":http.Redirect(w,r,target.URL,http.StatusFound);return
    case "wrong type":w.Header().Set("Content-Type","text/html")
    case "missing no-store":w.Header().Del("Cache-Control")
    case "missing nosniff":w.Header().Del("X-Content-Type-Options")
    case "cookie":w.Header().Set("Set-Cookie","private-value=1")
    case "encoding":w.Header().Set("Content-Encoding","gzip")
    case "location":w.Header().Set("Location",target.URL)
    case "oversized":body=[]byte(strings.Repeat("a",maxOfflineResponse+1))
    case "bad JSON":body=[]byte("private-value")
    case "unsafe status":v:=status;v.ReleaseAllowed=true;body=clientTestJSON(t,v)
    case "unsafe health":body=clientTestJSON(t,OfflineHealth{SchemaVersion:1,HandlerAvailable:true,ControllerReady:true})
    case "unauthorized":w.WriteHeader(401);return
    }
    _,_=w.Write(body)
   }))
   if name=="unsafe health"{
    if got,err:=c.Health(context.Background());err!=ErrOfflineClient||got!=(OfflineHealth{}){t.Fatal("unsafe health accepted")}
   }else if got,err:=c.Status(context.Background());err!=ErrOfflineClient||got!=(Status{}){t.Fatal("unsafe response accepted")}
  })
 }
 if redirects.Load()!=0{t.Fatal("redirect followed")}
}

func TestOfflineClientConfig(t *testing.T){
 s,token:=transportFixture(t,context.Background())
 for _,tc:=range []struct{s *OfflineServer;token string}{{nil,token},{&OfflineServer{},token},{s,""},{s,"private-value"}}{
  if c,err:=NewOfflineClient(tc.s,tc.token);err!=ErrOfflineClient||c!=nil{t.Fatal("invalid client accepted")}
 }
 var c *OfflineClient
 if got,err:=c.Status(context.Background());err!=ErrOfflineClient||got!=(Status{}){t.Fatal("nil client")}
}
