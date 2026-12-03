package poc

import (
 "bytes"
 "crypto/rsa"
 "encoding/base64"
 "encoding/json"
 "errors"
 "math/big"
 "net/url"
 "strings"
)

// Offline candidate only. Expected endpoints must come from independently
// reviewed trusted service provenance, never from the payload being tested.
// Exact matching is not DNS/TLS/ownership or token authenticity verification.
type nativeJITCredentialExpectation struct{
 scheme,authorizationURL,authorizationURLV2,endpointURL string
}

func nativeJITReviewString(v json.RawMessage)(string,bool){
 var s string
 if len(v)==0 || json.Unmarshal(v,&s)!=nil || len(s)==0 || len(s)>16384{return "",false}
 for _,b:=range []byte(s){if b<33||b>126{return "",false}}
 return s,true
}
func nativeJITReviewHTTPS(s string)bool{
 u,err:=url.Parse(s)
 return err==nil && u.Scheme=="https" && u.Hostname()!="" && u.User==nil &&
  u.Opaque=="" && u.Fragment=="" && u.RawQuery=="" && !u.ForceQuery &&
  !strings.ContainsAny(s,"\\")
}

// Conservative, source-backed structural subset. No external requests,
// JWT parsing, signing, key export, logging or returned credential values.
// Actual service-issued shape/expiry/binding remain unverified.
func reviewNativeJITCredential(raw []byte,want nativeJITCredentialExpectation)error{
 deny:=errors.New("native JIT credential structure not verified")
 if len(raw)==0||len(raw)>65536{return deny}
 fields,ok:=nativeJITObject(bytes.TrimPrefix(raw,[]byte{0xef,0xbb,0xbf}))
 if !ok||len(fields)!=2{return deny}
 scheme,ok:=nativeJITReviewString(fields["Scheme"])
 if !ok||scheme!=want.scheme{return deny}
 data,ok:=nativeJITObject(fields["Data"])
 if !ok{return deny}
 values:=make(map[string]string,len(data))
 for k,v:=range data{
  s,ok:=nativeJITReviewString(v);if !ok{return deny}
  values[k]=s
 }
 switch scheme{
 case "OAuthAccessToken":
  // No assertion that a nonempty token is valid or intended for this job.
  if want.authorizationURL!=""||want.authorizationURLV2!=""||want.endpointURL!=""||
   len(values)!=1||values["token"]==""{return deny}
 case "OAuth":
  if values["clientId"]==""||!nativeJITReviewHTTPS(want.authorizationURL)||
   values["authorizationUrl"]!=want.authorizationURL{return deny}
  for k:=range values{
   switch k{case "clientId","authorizationUrl","authorizationUrlV2","oauthEndpointUrl","requireFipsCryptography":
   default:return deny}
  }
  if values["authorizationUrlV2"]!=want.authorizationURLV2||
   (want.authorizationURLV2!=""&&!nativeJITReviewHTTPS(want.authorizationURLV2)){return deny}
  endpoint:=values["oauthEndpointUrl"]
  if endpoint==""{
   // Runner v2.338.2 may select authorizationUrlV2 when both
   // allowAuthUrlV2 and HostContext.AllowAuthMigration are true.
   // Missing oauthEndpointUrl then falls back to that effective URL.
   // This offline review does not know those runtime flags. Only
   // permit fallback when both possible endpoints are identical.
   if want.authorizationURLV2!=""&&want.authorizationURLV2!=want.authorizationURL{return deny}
   endpoint=values["authorizationUrl"]
  }
  if !nativeJITReviewHTTPS(want.endpointURL)||endpoint!=want.endpointURL{return deny}
  if flag,exists:=values["requireFipsCryptography"];exists&&flag!="true"&&flag!="false"{return deny}
 default:return deny
 }
 return nil
}

// Pinned Unix RSA serialization candidate: eight exact lower-case keys,
// canonical Base64 byte arrays, fixed 2048-bit modulus and e=65537.
// Local upstream CreateKey uses 2048; service key sizes are not verified.
// Validate math via standard library and compare supplied CRT parameters;
// no signatures, export, persistence or public key returned. Go memory
// is not guaranteed zeroized. Not a service identity or authorization.
func reviewNativeJITRSA(raw []byte)error{
 deny:=errors.New("native JIT RSA structure not verified")
 if len(raw)==0||len(raw)>65536{return deny}
 fields,ok:=nativeJITObject(bytes.TrimPrefix(raw,[]byte{0xef,0xbb,0xbf}))
 if !ok||len(fields)!=8{return deny}
 parts:=map[string]*big.Int{}
 for name,size:=range map[string]int{"d":256,"dp":128,"dq":128,"exponent":3,"inverseQ":128,"modulus":256,"p":128,"q":128}{
  encoded,ok:=nativeJITReviewString(fields[name]);if !ok{return deny}
  value,err:=base64.StdEncoding.Strict().DecodeString(encoded)
  if err!=nil||len(value)!=size||base64.StdEncoding.EncodeToString(value)!=encoded{return deny}
  parts[name]=new(big.Int).SetBytes(value)
  if parts[name].Sign()<=0{return deny}
 }
 if parts["modulus"].BitLen()!=2048||parts["exponent"].Cmp(big.NewInt(65537))!=0{return deny}
 p,q:=parts["p"],parts["q"]
 if p.Cmp(q)==0||p.BitLen()!=1024||q.BitLen()!=1024||!p.ProbablyPrime(32)||!q.ProbablyPrime(32){return deny}
 k:=&rsa.PrivateKey{PublicKey:rsa.PublicKey{N:parts["modulus"],E:65537},D:parts["d"],Primes:[]*big.Int{p,q}}
 if k.Validate()!=nil{return deny}
 one:=big.NewInt(1)
 dp:=new(big.Int).Mod(k.D,new(big.Int).Sub(p,one))
 dq:=new(big.Int).Mod(k.D,new(big.Int).Sub(q,one))
 iq:=new(big.Int).ModInverse(q,p)
 if iq==nil||dp.Cmp(parts["dp"])!=0||dq.Cmp(parts["dq"])!=0||iq.Cmp(parts["inverseQ"])!=0{return deny}
 return nil
}
