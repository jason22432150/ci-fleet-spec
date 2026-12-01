package poc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAppJWTSignature(t *testing.T){
	key,err:=rsa.GenerateKey(rand.Reader,2048)
	if err!=nil{t.Fatal(err)}
	p:=pem.EncodeToMemory(&pem.Block{Type:"RSA PRIVATE KEY",Bytes:x509.MarshalPKCS1PrivateKey(key)})
	now:=time.Unix(1700000000,0)
	j,err:=signAppJWT("12345",p,now)
	if err!=nil{t.Fatal(err)}
	parts:=strings.Split(j,".")
	if len(parts)!=3{t.Fatal("invalid JWT")}
	sig,err:=base64.RawURLEncoding.DecodeString(parts[2])
	if err!=nil{t.Fatal(err)}
	h:=sha256.Sum256([]byte(parts[0]+"."+parts[1]))
	if rsa.VerifyPKCS1v15(&key.PublicKey,crypto.SHA256,h[:],sig)!=nil{t.Fatal("invalid signature")}
	raw,err:=base64.RawURLEncoding.DecodeString(parts[1])
	if err!=nil{t.Fatal(err)}
	var claims struct{Issuer string `json:"iss"`;Issued int64 `json:"iat"`;Expires int64 `json:"exp"`}
	if json.Unmarshal(raw,&claims)!=nil || claims.Issuer!="12345" || claims.Issued!=now.Add(-time.Minute).Unix() || claims.Expires!=now.Add(5*time.Minute).Unix(){t.Fatal("unexpected claims")}
	if _,err:=signAppJWT("12345",[]byte("fake-key"),now);err==nil{t.Fatal("invalid key accepted")}
}
func TestAppScopeExchange(t *testing.T){
	now:=time.Now()
	for _,tc:=range []struct{name,selection,permission string;want bool;posts int}{
		{"scoped","selected","read",true,1},
		{"all repos","all","read",false,0},
		{"overprivileged","selected","write",false,1},
	}{
		t.Run(tc.name,func(t *testing.T){
			posts:=0
			metadata:=`{"id":1478892166,"full_name":"jason22432150/ci-fleet-sandbox","private":true,"visibility":"private"}`
			server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
				switch r.URL.Path{
				case "/repos/"+AppSandboxName+"/installation":
					if r.Method!="GET" || r.Header.Get("Authorization")!="Bearer fake-jwt"{t.Error("wrong installation lookup")}
					json.NewEncoder(w).Encode(map[string]any{"id":9,"repository_selection":tc.selection,"account":map[string]string{"login":"jason22432150"}})
				case "/app/installations/9/access_tokens":
					posts++
					if r.Method!="POST" || r.Header.Get("Authorization")!="Bearer fake-jwt"{t.Error("wrong exchange request")}
					var request struct{IDs []int64 `json:"repository_ids"`;Permissions map[string]string `json:"permissions"`}
					if json.NewDecoder(r.Body).Decode(&request)!=nil || len(request.IDs)!=1 || request.IDs[0]!=appSandboxID || len(request.Permissions)!=1 || request.Permissions["administration"]!="read"{t.Error("unsafe token request")}
					w.WriteHeader(201)
					json.NewEncoder(w).Encode(map[string]any{"token":"fake-installation-token","expires_at":now.Add(time.Hour),"permissions":map[string]string{"administration":tc.permission,"metadata":"read"}})
				case "/installation/repositories":
					if r.Method!="GET" || r.Header.Get("Authorization")!="Bearer fake-installation-token"{t.Error("wrong token scope request")}
					w.Write([]byte(`{"total_count":1,"repositories":[`+metadata+`]}`))
				case "/repos/"+AppSandboxName:
					if r.Method!="GET" || r.Header.Get("Authorization")!="Bearer fake-installation-token"{t.Error("wrong repo request")}
					w.Write([]byte(metadata))
				default:t.Error("unexpected request");w.WriteHeader(404)
				}
			}))
			defer server.Close()
			e,err:=checkAppScope(context.Background(),server.Client(),server.URL,"fake-jwt",now)
			if (err==nil)!=tc.want || e.MetadataMatches!=tc.want || posts!=tc.posts{t.Fatal("unexpected exchange outcome")}
			if err!=nil && strings.Contains(err.Error(),"fake-installation-token"){t.Fatal("secret leaked")}
		})
	}
}
