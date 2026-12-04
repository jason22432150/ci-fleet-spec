package management

import (
 "context"
 "encoding/json"
 "io"
 "net"
 "net/http"
 "strings"
 "testing"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/capacity"
)

func transportFixture(t *testing.T,ctx context.Context)(*OfflineServer,string){
 t.Helper()
 raw,now,rev:=statusFixture(t,capacity.Busy,4)
 s,token,err:=StartOfflineServer(ctx,raw,rev,"private-generation",now)
 if err!=nil||s==nil||!validToken(token){t.Fatal("start failed",err)}
 t.Cleanup(func(){
  if err:=s.Shutdown(context.Background());err!=nil{t.Error("cleanup failed",err)}
 })
 return s,token
}

func transportClient(t *testing.T)*http.Client{
 t.Helper()
 transport:=&http.Transport{Proxy:nil,DisableKeepAlives:true,DialContext:(&net.Dialer{Timeout:2*time.Second}).DialContext}
 t.Cleanup(transport.CloseIdleConnections)
 return &http.Client{Transport:transport,Timeout:6*time.Second,
 CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
}

func transportGet(t *testing.T,client *http.Client,authority,path,token string)(int,[]byte,http.Header){
 t.Helper()
 r,err:=http.NewRequest(http.MethodGet,"http://"+authority+path,nil);if err!=nil{t.Fatal(err)}
 if token!=""{r.Header.Set("Authorization","Bearer "+token)}
 resp,err:=client.Do(r);if err!=nil{t.Fatal("request failed",err)}
 defer resp.Body.Close()
 raw,err:=io.ReadAll(io.LimitReader(resp.Body,65537));if err!=nil||len(raw)>65536{t.Fatal("bad response",err)}
 return resp.StatusCode,raw,resp.Header
}

func TestOfflineTransportHTTP(t *testing.T){
 s,token:=transportFixture(t,context.Background())
 host,_,err:=net.SplitHostPort(s.Authority());if err!=nil||host!="127.0.0.1"{t.Fatal("not literal loopback")}
 c:=transportClient(t)
 code,raw,headers:=transportGet(t,c,s.Authority(),"/api/v1/status",token)
 var status Status
 if code!=200||json.Unmarshal(raw,&status)!=nil||status.Lifecycle.Busy!=1||
 status.LiveStatusKnown||status.AdmissionAllowed||status.ReleaseAllowed||status.CleanupAllowed||
 strings.Contains(string(raw),"private-")||headers.Get("Cache-Control")!="no-store"{t.Fatal("unsafe status",code)}
 code,raw,_=transportGet(t,c,s.Authority(),"/api/v1/health",token)
 var health map[string]any
 if code!=200||json.Unmarshal(raw,&health)!=nil||health["controller_ready"]!=false||health["handler_available"]!=true{t.Fatal("bad health",code)}
 for _,tc:=range []struct{path,token string;code int}{
 {"/api/v1/status","",401},
 {"/api/v1/status",strings.Repeat("ab",32),401},
 {"/api/v1/status?secret=private-value",token,400},
 {"/api/v1/missing",token,404},
 }{
  got,body,_:=transportGet(t,c,s.Authority(),tc.path,tc.token)
  if got!=tc.code||strings.Contains(string(body),"private-")||strings.Contains(string(body),token){t.Fatal("unsafe rejection",got)}
 }
 // Exercise a real request with a mismatched Host header.
 r,err:=http.NewRequest(http.MethodGet,"http://"+s.Authority()+"/api/v1/status",nil);if err!=nil{t.Fatal(err)}
 r.Host="example.invalid";r.Header.Set("Authorization","Bearer "+token)
 resp,err:=c.Do(r);if err!=nil{t.Fatal(err)}
 resp.Body.Close();if resp.StatusCode!=403{t.Fatal("host mismatch",resp.StatusCode)}
}

func TestOfflineTransportShutdown(t *testing.T){
 s,_:=transportFixture(t,context.Background())
 if err:=s.Shutdown(context.Background());err!=nil{t.Fatal(err)}
 select{case <-s.Done():default:t.Fatal("serve loop not stopped")}
 if err:=s.Shutdown(context.Background());err!=nil{t.Fatal("repeat shutdown",err)}
 c,err:=net.DialTimeout("tcp4",s.Authority(),time.Second)
 if err==nil{c.Close();t.Fatal("listener still accepting")}
}

func TestOfflineTransportCancellation(t *testing.T){
 ctx,cancel:=context.WithCancel(context.Background());defer cancel()
 s,_:=transportFixture(t,ctx)
 c,err:=net.DialTimeout("tcp4",s.Authority(),time.Second);if err!=nil{t.Fatal(err)}
 defer c.Close()
 // A half-written request is an active connection, not a CI job.
 if _,err:=io.WriteString(c,"GET /api/v1/status HTTP/1.1\r\n");err!=nil{t.Fatal(err)}
 cancel()
 select{case <-s.Done():case <-time.After(5*time.Second):t.Fatal("cancellation did not stop listener")}
 if err:=c.SetReadDeadline(time.Now().Add(5*time.Second));err!=nil{t.Fatal(err)}
 _,err=io.ReadAll(c)
 if e,ok:=err.(net.Error);ok&&e.Timeout(){t.Fatal("connection not closed")}
}

func TestOfflineTransportConfig(t *testing.T){
 raw,now,rev:=statusFixture(t,capacity.Reserved,1)
 ctx,cancel:=context.WithCancel(context.Background());cancel()
 for _,tc:=range []struct{ctx context.Context;generation string;payload []byte}{
 {nil,"private-generation",raw},{ctx,"private-generation",raw},
 {context.Background(),"wrong",raw},{context.Background(),"private-generation",[]byte("invalid")},
 }{
  s,token,err:=StartOfflineServer(tc.ctx,tc.payload,rev,tc.generation,now)
  if err==nil||s!=nil||token!=""{t.Fatal("invalid start accepted")}
 }
 s1,token1:=transportFixture(t,context.Background())
 s2,token2:=transportFixture(t,context.Background())
 if token1==token2||s1.Authority()==s2.Authority(){t.Fatal("sessions not independent")}
 code,_,_:=transportGet(t,transportClient(t),s2.Authority(),"/api/v1/status",token1)
 if code!=401{t.Fatal("cross-session token accepted")}
}

func TestOfflineTransportHeaderLimit(t *testing.T){
 s,token:=transportFixture(t,context.Background())
 r,err:=http.NewRequest(http.MethodGet,"http://"+s.Authority()+"/api/v1/status",nil);if err!=nil{t.Fatal(err)}
 r.Header.Set("Authorization","Bearer "+token)
 r.Header.Set("X-Oversized",strings.Repeat("a",32<<10))
 resp,err:=transportClient(t).Do(r);if err!=nil{t.Fatal(err)}
 defer resp.Body.Close()
 if resp.StatusCode!=http.StatusRequestHeaderFieldsTooLarge{t.Fatal("oversized header accepted",resp.StatusCode)}
}

func TestOfflineTransportSlowHeader(t *testing.T){
 s,_:=transportFixture(t,context.Background())
 c,err:=net.DialTimeout("tcp4",s.Authority(),time.Second);if err!=nil{t.Fatal(err)}
 defer c.Close()
 if err:=c.SetDeadline(time.Now().Add(6*time.Second));err!=nil{t.Fatal(err)}
 if _,err:=io.WriteString(c,"GET /api/v1/status HTTP/1.1\r\nHost: ");err!=nil{t.Fatal(err)}
 _,err=io.ReadAll(c)
 if e,ok:=err.(net.Error);ok&&e.Timeout(){t.Fatal("slow header was not terminated")}
}

func TestOfflineTransportBoundedListener(t *testing.T){
 l,err:=net.Listen("tcp4","127.0.0.1:0");if err!=nil{t.Fatal(err)}
 b:=newBoundedListener(l,1);defer b.Close()
 client,err:=net.DialTimeout("tcp4",l.Addr().String(),time.Second);if err!=nil{t.Fatal(err)}
 defer client.Close()
 first,err:=b.Accept();if err!=nil{t.Fatal(err)}
 defer first.Close()
 if len(b.slots)!=1{t.Fatal("slot not held")}
 next,err:=net.DialTimeout("tcp4",l.Addr().String(),time.Second);if err!=nil{t.Fatal(err)}
 defer next.Close()
 type outcome struct{conn net.Conn;err error}
 result:=make(chan outcome,1)
 go func(){c,e:=b.Accept();result<-outcome{c,e}}()
 select{
 case got:=<-result:if got.conn!=nil{got.conn.Close()};t.Fatal("capacity limit bypassed")
 case <-time.After(100*time.Millisecond):
 }
 _=first.Close();_=first.Close()
 select{
 case got:=<-result:
  if got.err!=nil||got.conn==nil{t.Fatal("slot not released",got.err)}
  defer got.conn.Close()
  if len(b.slots)!=1{t.Fatal("double release")}
 case <-time.After(5*time.Second):t.Fatal("accept remained blocked")
 }
 go func(){c,e:=b.Accept();result<-outcome{c,e}}()
 _=b.Close()
 select{
 case got:=<-result:if got.conn!=nil{got.conn.Close()};if got.err==nil{t.Fatal("closed listener accepted")}
 case <-time.After(5*time.Second):t.Fatal("close did not wake Accept")
 }
}
