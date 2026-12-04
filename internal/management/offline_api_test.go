package management

import (
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "sync"
 "testing"
 "time"

 "github.com/jason22432150/ci-fleet-spec/internal/capacity"
)

const testAuthority="127.0.0.1:8765"

// Synthetic token for tests only, not a real credential.
var testToken=strings.Repeat("ab",32)

func apiFixture(t *testing.T)*OfflineAPI{
 t.Helper()
 raw,now,rev:=statusFixture(t,capacity.Busy,4)
 api,err:=NewOfflineAPI(testAuthority,testToken,raw,rev,"private-generation",now)
 if err!=nil{t.Fatal(err)}
 return api
}

func apiRequest(path string)*http.Request{
 r:=httptest.NewRequest(http.MethodGet,path,nil)
 r.Host=testAuthority
 r.RemoteAddr="127.0.0.1:51234"
 r.Header.Set("Authorization","Bearer "+testToken)
 return r
}

func TestOfflineAPIStatus(t *testing.T){
 api:=apiFixture(t)
 w:=httptest.NewRecorder()
 api.ServeHTTP(w,apiRequest("/api/v1/status"))
 var got Status
 if w.Code!=200||json.Unmarshal(w.Body.Bytes(),&got)!=nil||got.SchemaVersion!=1||
 got.Source!="offline_checkpoint"||got.Relation!=capacity.RecoveryUnanchored||
 got.Lifecycle.Busy!=1||got.ReservationRecords!=1||got.LiveStatusKnown||
 got.AdmissionAllowed||got.ReleaseAllowed||got.CleanupAllowed||
 strings.Contains(w.Body.String(),"private-")||strings.Contains(w.Body.String(),testToken){
  t.Fatal("unsafe status",w.Code,w.Body.String())
 }
 if w.Header().Get("Cache-Control")!="no-store"||
 w.Header().Get("Content-Type")!="application/json; charset=utf-8"||
 w.Header().Get("X-Content-Type-Options")!="nosniff"||
 w.Header().Get("Content-Security-Policy")==""||
 w.Header().Get("Access-Control-Allow-Origin")!=""||
 w.Header().Get("Set-Cookie")!=""{t.Fatal("missing safe response headers")}
 w=httptest.NewRecorder();api.ServeHTTP(w,apiRequest("/api/v1/health"))
 var health map[string]any
 if w.Code!=200||json.Unmarshal(w.Body.Bytes(),&health)!=nil||
 health["handler_available"]!=true||health["controller_ready"]!=false||
 health["live_status_known"]!=false||health["admission_allowed"]!=false{t.Fatal("unsafe health",w.Body.String())}
}

func TestOfflineAPIRejects(t *testing.T){
 for _,tc:=range []struct{name string; edit func(*http.Request);code int}{
 {"no auth",func(r *http.Request){r.Header.Del("Authorization")},401},
 {"wrong token",func(r *http.Request){r.Header.Set("Authorization","Bearer "+strings.Repeat("cd",32))},401},
 {"malformed token",func(r *http.Request){r.Header.Set("Authorization","Bearer private-secret")},401},
 {"duplicate auth",func(r *http.Request){r.Header.Add("Authorization","Bearer "+testToken)},401},
 {"query token",func(r *http.Request){r.URL.RawQuery="token=private-secret";r.RequestURI+="?"+r.URL.RawQuery},400},
 {"empty query",func(r *http.Request){r.URL.ForceQuery=true;r.RequestURI+="?"},400},
 {"wrong host",func(r *http.Request){r.Host="private-host:8765"},403},
 {"wrong port",func(r *http.Request){r.Host="127.0.0.1:8766"},403},
 {"remote peer",func(r *http.Request){r.RemoteAddr="192.0.2.1:1234"},403},
 {"invalid peer",func(r *http.Request){r.RemoteAddr="private-peer"},403},
 {"origin",func(r *http.Request){r.Header.Set("Origin","https://private-site.example")},403},
 {"empty origin",func(r *http.Request){r.Header.Set("Origin","")},403},
 {"forwarded",func(r *http.Request){r.Header.Set("Forwarded","for=127.0.0.1")},403},
 {"forwarded for",func(r *http.Request){r.Header.Set("X-Forwarded-For","127.0.0.1")},403},
 {"forwarded host",func(r *http.Request){r.Header.Set("X-Forwarded-Host",testAuthority)},403},
 {"forwarded proto",func(r *http.Request){r.Header.Set("X-Forwarded-Proto","https")},403},
 {"cookie",func(r *http.Request){r.Header.Set("Cookie","session=private-secret")},403},
 {"browser metadata",func(r *http.Request){r.Header.Set("Sec-Fetch-Site","same-origin")},403},
 {"absolute URL",func(r *http.Request){r.URL.Scheme="http";r.URL.Host=testAuthority},403},
 {"POST",func(r *http.Request){r.Method="POST"},405},
 {"HEAD",func(r *http.Request){r.Method="HEAD"},405},
 {"OPTIONS",func(r *http.Request){r.Method="OPTIONS"},405},
 {"body",func(r *http.Request){r.ContentLength=1},400},
 {"chunked",func(r *http.Request){r.TransferEncoding=[]string{"chunked"}},400},
 {"escaped path",func(r *http.Request){r.URL.RawPath="/api/v1/%73tatus";r.RequestURI=r.URL.RawPath},400},
 {"unknown path",func(r *http.Request){r.URL.Path="/api/v1/private-path";r.RequestURI=r.URL.Path},404},
 {"traversal",func(r *http.Request){r.URL.Path="/api/v1/../v1/status";r.RequestURI=r.URL.Path},404},
 }{t.Run(tc.name,func(t *testing.T){
  r:=apiRequest("/api/v1/status");tc.edit(r)
  w:=httptest.NewRecorder();apiFixture(t).ServeHTTP(w,r)
  if w.Code!=tc.code||w.Header().Get("Cache-Control")!="no-store"||
   strings.Contains(w.Body.String(),"private-")||strings.Contains(w.Body.String(),testToken)||
   strings.Contains(w.Body.String(),"lifecycle_records")||w.Header().Get("Access-Control-Allow-Origin")!=""{
   t.Fatal("unsafe error",w.Code,w.Body.String())
  }
 })}
}

func TestOfflineAPIConfig(t *testing.T){
 raw,now,rev:=statusFixture(t,capacity.Reserved,1)
 for _,authority:=range []string{"localhost:8765","0.0.0.0:8765","127.0.0.2:8765","127.0.0.1:0","127.0.0.1:08765","[::]:8765","127.0.0.1:65536"}{
  if got,err:=NewOfflineAPI(authority,testToken,raw,rev,"private-generation",now);err==nil||got!=nil{t.Fatal("unsafe authority",authority)}
 }
 for _,token:=range []string{"",strings.Repeat("0",64),strings.Repeat("AB",32),strings.Repeat("z",64),"private-secret"}{
  if got,err:=NewOfflineAPI(testAuthority,token,raw,rev,"private-generation",now);err==nil||got!=nil{t.Fatal("unsafe token")}
 }
 if got,err:=NewOfflineAPI(testAuthority,testToken,raw,rev,"wrong",now);err==nil||got!=nil{t.Fatal("invalid checkpoint")}
 if got,err:=NewOfflineAPI(testAuthority,testToken,raw,rev,"private-generation",now.Add(-time.Second));err==nil||got!=nil{t.Fatal("future checkpoint")}
 api,err:=NewOfflineAPI("[::1]:8765",testToken,raw,rev,"private-generation",now);if err!=nil{t.Fatal(err)}
 r:=apiRequest("/api/v1/status");r.Host="[::1]:8765";r.RemoteAddr="[::1]:51234"
 w:=httptest.NewRecorder();api.ServeHTTP(w,r);if w.Code!=200{t.Fatal("IPv6 loopback",w.Code)}
 var empty OfflineAPI
 w=httptest.NewRecorder();empty.ServeHTTP(w,r);if w.Code!=503{t.Fatal("zero API",w.Code)}
}

func TestOfflineAPIConcurrent(t *testing.T){
 api:=apiFixture(t)
 var wg sync.WaitGroup
 for i:=0;i<32;i++{
  wg.Add(1)
  go func(){defer wg.Done();w:=httptest.NewRecorder();api.ServeHTTP(w,apiRequest("/api/v1/status"));if w.Code!=200{t.Error(w.Code)}}()
 }
 wg.Wait()
}
