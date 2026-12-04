package management

import (
 "crypto/sha256"
 "crypto/subtle"
 "encoding/hex"
 "encoding/json"
 "errors"
 "net"
 "net/http"
 "strconv"
 "strings"
 "time"
)

var ErrAPIConfig=errors.New("offline management API configuration invalid")

// OfflineAPI is an immutable read-only handler. It does not listen on a
// socket, load secrets, read the DB, or expose controller operations.
// The caller must enforce a direct loopback transport, generate a
// high-entropy token and keep it out of logs, URLs and browser storage.
type OfflineAPI struct {
 authority string
 tokenHash [32]byte
 statusJSON []byte
}

func validAuthority(authority string)bool{
 host,port,err:=net.SplitHostPort(authority)
 if err!=nil||(host!="127.0.0.1"&&host!="::1"){return false}
 n,err:=strconv.Atoi(port)
 return err==nil&&n>0&&n<=65535&&net.JoinHostPort(host,strconv.Itoa(n))==authority
}

func validToken(token string)bool{
 if len(token)!=64{return false}
 for _,c:=range token{
  if !(c>='0'&&c<='9'||c>='a'&&c<='f'){return false}
 }
 decoded,err:=hex.DecodeString(token)
 if err!=nil{return false}
 var nonzero byte
 for _,b:=range decoded{nonzero|=b}
 return nonzero!=0
}

// NewOfflineAPI accepts only independently validated canonical historical
// checkpoint input. A caller-created Status cannot bypass InspectStatus.
// token is 32 random bytes encoded as lowercase hex; format validation
// cannot establish randomness. Only the token digest is retained.
func NewOfflineAPI(authority,token string,payload []byte,revision int64,generation string,now time.Time)(*OfflineAPI,error){
 if !validAuthority(authority)||!validToken(token){return nil,ErrAPIConfig}
 status,err:=InspectStatus(payload,revision,generation,now)
 if err!=nil{return nil,err}
 raw,err:=json.Marshal(status)
 if err!=nil{return nil,ErrAPIConfig}
 return &OfflineAPI{authority:authority,tokenHash:sha256.Sum256([]byte(token)),statusJSON:append(raw,'\n')},nil
}

func localPeer(address string)bool{
 host,port,err:=net.SplitHostPort(address)
 if err!=nil{return false}
 n,err:=strconv.Atoi(port)
 ip:=net.ParseIP(host)
 return err==nil&&n>0&&n<=65535&&ip!=nil&&ip.IsLoopback()
}

func apiError(w http.ResponseWriter,code int,message string){
 w.WriteHeader(code)
 // All messages are fixed strings, not caller input or internal errors.
 _=json.NewEncoder(w).Encode(struct{Error string `json:"error"`}{message})
}

// ServeHTTP requires literal expected authority and a loopback peer.
// No proxy support, CORS, cookies, query credentials, request bodies,
// redirects or path normalization. Browser-origin requests are denied.
// These checks are defense in depth, not authentication of a local user.
func(a *OfflineAPI)ServeHTTP(w http.ResponseWriter,r *http.Request){
 h:=w.Header()
 h.Set("Content-Type","application/json; charset=utf-8")
 h.Set("Cache-Control","no-store")
 h.Set("X-Content-Type-Options","nosniff")
 h.Set("Content-Security-Policy","default-src 'none'; frame-ancestors 'none'")
 h.Set("Referrer-Policy","no-referrer")
 if a==nil||len(a.statusJSON)==0{
  apiError(w,http.StatusServiceUnavailable,"unavailable");return
 }
 if r==nil||r.URL==nil||!localPeer(r.RemoteAddr)||r.Host!=a.authority||
  r.URL.IsAbs()||r.URL.Host!=""||r.URL.User!=nil||
  r.Header.Values("Origin")!=nil||r.Header.Values("Forwarded")!=nil||
  r.Header.Values("X-Forwarded-For")!=nil||r.Header.Values("X-Forwarded-Host")!=nil||
  r.Header.Values("X-Forwarded-Proto")!=nil||r.Header.Values("Cookie")!=nil||
  r.Header.Values("Sec-Fetch-Site")!=nil{
  apiError(w,http.StatusForbidden,"forbidden");return
 }
 auth:=r.Header.Values("Authorization")
 if len(auth)!=1||!strings.HasPrefix(auth[0],"Bearer ")||!validToken(strings.TrimPrefix(auth[0],"Bearer ")){
  h.Set("WWW-Authenticate",`Bearer realm="ci-fleet-offline"`)
  apiError(w,http.StatusUnauthorized,"unauthorized");return
 }
 sum:=sha256.Sum256([]byte(strings.TrimPrefix(auth[0],"Bearer ")))
 if subtle.ConstantTimeCompare(sum[:],a.tokenHash[:])!=1{
  h.Set("WWW-Authenticate",`Bearer realm="ci-fleet-offline"`)
  apiError(w,http.StatusUnauthorized,"unauthorized");return
 }
 if r.Method!=http.MethodGet{
  h.Set("Allow","GET");apiError(w,http.StatusMethodNotAllowed,"method_not_allowed");return
 }
 if r.URL.RawQuery!=""||r.URL.ForceQuery||r.URL.RawPath!=""||r.URL.Fragment!=""||
  r.URL.Opaque!=""||r.RequestURI!=r.URL.Path||r.ContentLength!=0||
  len(r.TransferEncoding)!=0||(r.Body!=nil&&r.Body!=http.NoBody){
  apiError(w,http.StatusBadRequest,"invalid_request");return
 }
 switch r.URL.Path{
 case "/api/v1/status":
  w.WriteHeader(http.StatusOK)
  _,_=w.Write(a.statusJSON)
 case "/api/v1/health":
  w.WriteHeader(http.StatusOK)
  _,_=w.Write([]byte("{\"schema_version\":1,\"handler_available\":true,\"live_status_known\":false,\"controller_ready\":false,\"admission_allowed\":false}\n"))
 default:
  apiError(w,http.StatusNotFound,"not_found")
 }
}
