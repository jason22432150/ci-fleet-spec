package poc

import (
 "bytes"
 "encoding/base64"
 "encoding/json"
 "errors"
)

// Offline-only candidate. Expected identity and exact URLs are separate
// inputs, not inferred from the encoded payload. A passing review is
// neither an authenticated JIT config nor permission to seed or launch.
type nativeJITBootstrapExpectation struct{
 binding NativeJobBinding
 poolID int32
 serverURL,serverURLV2,githubURL string
 credential nativeJITCredentialExpectation
}

func reviewNativeJITBootstrapSettings(raw []byte,want nativeJITBootstrapExpectation)error{
 deny:=errors.New("native JIT bootstrap settings not verified")
 if reviewNativeJITRunnerSettings(raw,want.binding,want.poolID)!=nil{return deny}
 fields,ok:=nativeJITObject(bytes.TrimPrefix(raw,[]byte{0xef,0xbb,0xbf}))
 if !ok{return deny}
 // Conservative reviewed subset: do not silently accept unreviewed
 // flow flags, monitor sockets, session recovery or arbitrary settings.
 for key:=range fields{
  switch key{
  case "AgentId","AgentName","PoolId","WorkFolder","Ephemeral","DisableUpdate","ServerUrl","ServerUrlV2","GitHubUrl":
  default:return deny
  }
 }
 if want.serverURL==""&&want.serverURLV2==""{return deny}
 if want.githubURL!=""&&want.githubURL!="https://github.com/jason22432150/ci-fleet-sandbox"{return deny}
 for _,item:=range []struct{field,expected string}{
  {"ServerUrl",want.serverURL},{"ServerUrlV2",want.serverURLV2},{"GitHubUrl",want.githubURL},
 }{
  value,exists:=fields[item.field]
  if item.expected==""{
   // Upstream JIT may omit or serialize an empty URL. Null and wrong
   // types are rejected; no default endpoint is invented.
   if exists&&string(value)!="\"\""{return deny}
   continue
  }
  observed,ok:=nativeJITReviewString(value)
  if !ok||!nativeJITReviewHTTPS(item.expected)||observed!=item.expected{return deny}
 }
 return nil
}

// All three files must pass their independent reviews in one call. No
// decoded payload, hash of credentials, error detail, authorization flag
// or writable file is returned. No live callers, I/O or network.
func reviewNativeJITBootstrap(encoded string,want nativeJITBootstrapExpectation)error{
 if ValidateNativeJITLayout(encoded)!=nil{return errors.New("native JIT bootstrap layout not verified")}
 raw,err:=base64.StdEncoding.Strict().DecodeString(encoded)
 if err!=nil{return errors.New("native JIT bootstrap layout not verified")}
 fields,ok:=nativeJITObject(raw)
 if !ok||len(fields)!=3{return errors.New("native JIT bootstrap layout not verified")}
 for _,name:=range []string{".runner",".credentials",".credentials_rsaparams"}{
  var value string
  if json.Unmarshal(fields[name],&value)!=nil{return errors.New("native JIT bootstrap layout not verified")}
  body,err:=base64.StdEncoding.Strict().DecodeString(value)
  if err!=nil{return errors.New("native JIT bootstrap layout not verified")}
  switch name{
  case ".runner":
   if reviewNativeJITBootstrapSettings(body,want)!=nil{return errors.New("native JIT bootstrap settings not verified")}
  case ".credentials":
   if reviewNativeJITCredential(body,want.credential)!=nil{return errors.New("native JIT bootstrap credential not verified")}
  case ".credentials_rsaparams":
   if reviewNativeJITRSA(body)!=nil{return errors.New("native JIT bootstrap RSA not verified")}
  }
 }
 return nil
}
