package poc

import (
 "crypto/rand"
 "crypto/rsa"
 "encoding/base64"
 "encoding/json"
 "math/big"
 "strings"
 "testing"
)

func TestNativeJITCredentialReview(t *testing.T){
 const auth="https://service.invalid/authorize"
 const endpoint="https://service.invalid/token"
 oauth:=nativeJITCredentialExpectation{scheme:"OAuth",authorizationURL:auth,endpointURL:endpoint}
 access:=nativeJITCredentialExpectation{scheme:"OAuthAccessToken"}
 good:=`{"Scheme":"OAuth","Data":{"clientId":"synthetic","authorizationUrl":"https://service.invalid/authorize","oauthEndpointUrl":"https://service.invalid/token"}}`
 token:=`{"Scheme":"OAuthAccessToken","Data":{"token":"synthetic-only"}}`
 fallback:=oauth;fallback.endpointURL=auth
 v2:=oauth;v2.authorizationURLV2="https://service.invalid/v2"
 v2Fallback:=v2;v2Fallback.endpointURL=auth
 v2Effective:=v2;v2Effective.endpointURL=v2.authorizationURLV2
 sameV2:=fallback;sameV2.authorizationURLV2=auth
 missingEndpoint:=strings.Replace(good,`,"oauthEndpointUrl":"https://service.invalid/token"`,"",1)
 ambiguous:=strings.Replace(missingEndpoint,`"clientId":`,`"authorizationUrlV2":"https://service.invalid/v2","clientId":`,1)
 for _,tc:=range []struct{name,raw string;want nativeJITCredentialExpectation;ok bool}{
  {"oauth",good,oauth,true},
  {"BOM","\ufeff"+good,oauth,true},
  {"token",token,access,true},
  {"fallback",strings.Replace(good,`,"oauthEndpointUrl":"https://service.invalid/token"`,"",1),fallback,true},
  {"explicit v2",strings.Replace(good,`"clientId":`,`"authorizationUrlV2":"https://service.invalid/v2","clientId":`,1),v2,true},
  {"ambiguous v2 fallback legacy expectation",ambiguous,v2Fallback,false},
  {"ambiguous v2 fallback migrated expectation",ambiguous,v2Effective,false},
  {"identical v2 fallback",strings.Replace(missingEndpoint,`"clientId":`,`"authorizationUrlV2":"https://service.invalid/authorize","clientId":`,1),sameV2,true},
  {"empty explicit endpoint",strings.Replace(good,endpoint,"",1),fallback,false},
  {"wrong scheme",good,access,false},
  {"unknown scheme",strings.Replace(good,"OAuth","Other",1),oauth,false},
  {"wrong endpoint",strings.Replace(good,"service.invalid/token","other.invalid/token",1),oauth,false},
  {"wrong auth",strings.Replace(good,"service.invalid/authorize","other.invalid/authorize",1),oauth,false},
  {"unexpected v2",strings.Replace(good,`"clientId":`,`"authorizationUrlV2":"https://service.invalid/v2","clientId":`,1),oauth,false},
  {"missing client",strings.Replace(good,`"clientId":"synthetic",`,"",1),oauth,false},
  {"null token",strings.Replace(token,`"synthetic-only"`,"null",1),access,false},
  {"empty token",strings.Replace(token,"synthetic-only","",1),access,false},
  {"numeric token",strings.Replace(token,`"synthetic-only"`,"123",1),access,false},
  {"duplicate nested",strings.Replace(token,`"token":`,`"TOKEN":"other","token":`,1),access,false},
  {"unknown field",strings.Replace(token,`"token":`,`"extra":"other","token":`,1),access,false},
  {"trailing",token+"{}",access,false},
  {"oversize",strings.Repeat(" ",65537),access,false},
  {"empty","",access,false},
 }{t.Run(tc.name,func(t *testing.T){
  err:=reviewNativeJITCredential([]byte(tc.raw),tc.want)
  if (err==nil)!=tc.ok{t.Fatal("unexpected credential review")}
  if err!=nil&&err.Error()!="native JIT credential structure not verified"{t.Fatal("unexpected error")}
 })}
 for _,s:=range []string{"http://service.invalid","https://user@service.invalid","https://service.invalid/?q=x","https://service.invalid/#fragment","https:///path","https://service.invalid/\\path"}{
  if nativeJITReviewHTTPS(s){t.Fatal("unsafe endpoint shape accepted")}
 }
}

func nativeJITSyntheticRSAFixture(t *testing.T)map[string]string{
 t.Helper()
 // Disposable synthetic key generated in memory, never service-issued,
 // never printed or persisted. Only canonical .NET parameter fixtures.
 k,err:=rsa.GenerateKey(rand.Reader,2048)
 if err!=nil{t.Fatal("synthetic RSA generation failed")}
 p,q:=k.Primes[0],k.Primes[1]
 one:=big.NewInt(1)
 enc:=func(v *big.Int,n int)string{return base64.StdEncoding.EncodeToString(v.FillBytes(make([]byte,n)))}
 fixture:=map[string]string{
  "d":enc(k.D,256),"dp":enc(new(big.Int).Mod(k.D,new(big.Int).Sub(p,one)),128),
  "dq":enc(new(big.Int).Mod(k.D,new(big.Int).Sub(q,one)),128),
  "exponent":enc(big.NewInt(int64(k.E)),3),"inverseQ":enc(new(big.Int).ModInverse(q,p),128),
  "modulus":enc(k.N,256),"p":enc(p,128),"q":enc(q,128),
 }
 return fixture
}

func TestNativeJITRSAReview(t *testing.T){
 fixture:=nativeJITSyntheticRSAFixture(t)
 one:=big.NewInt(1)
 modulusBytes,err:=base64.StdEncoding.DecodeString(fixture["modulus"])
 if err!=nil{t.Fatal("synthetic modulus decode")}
 modulus:=new(big.Int).SetBytes(modulusBytes)
 enc:=func(v *big.Int,n int)string{return base64.StdEncoding.EncodeToString(v.FillBytes(make([]byte,n)))}
 for _,tc:=range []struct{name string;edit func(map[string]string);ok bool}{
  {"valid",nil,true},
  {"missing",func(m map[string]string){delete(m,"d")},false},
  {"extra",func(m map[string]string){m["extra"]="AA=="},false},
  {"wrong case",func(m map[string]string){m["D"]=m["d"];delete(m,"d")},false},
  {"invalid base64",func(m map[string]string){m["d"]="!"},false},
  {"short",func(m map[string]string){m["d"]="AQ=="},false},
  {"zero",func(m map[string]string){m["d"]=enc(big.NewInt(0),256)},false},
  {"exponent",func(m map[string]string){m["exponent"]=enc(big.NewInt(3),3)},false},
  {"same primes",func(m map[string]string){m["q"]=m["p"]},false},
  {"modulus mismatch",func(m map[string]string){m["modulus"]=enc(new(big.Int).Add(modulus,one),256)},false},
  {"crt mismatch",func(m map[string]string){m["dp"]=enc(big.NewInt(1),128)},false},
  {"inverse mismatch",func(m map[string]string){m["inverseQ"]=enc(big.NewInt(1),128)},false},
 }{t.Run(tc.name,func(t *testing.T){
  m:=map[string]string{};for n,v:=range fixture{m[n]=v}
  if tc.edit!=nil{tc.edit(m)}
  raw,err:=json.Marshal(m);if err!=nil{t.Fatal("fixture marshal")}
  err=reviewNativeJITRSA(raw)
  if (err==nil)!=tc.ok{t.Fatal("unexpected RSA review")}
  if err!=nil&&err.Error()!="native JIT RSA structure not verified"{t.Fatal("unexpected error")}
 })}
}
