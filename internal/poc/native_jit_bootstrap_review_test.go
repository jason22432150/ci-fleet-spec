package poc

import (
 "encoding/base64"
 "encoding/json"
 "strings"
 "testing"
)

func TestNativeJITBootstrapReview(t *testing.T){
 b:=NativeJobBinding{RepositoryID:appSandboxID,SetID:7,RunID:99,RequestID:42,RunnerID:5,
  Label:"ci-fleet-p00-job-0123456789abcdef01234567",Commit:jobTestSHA,
  Stage:"p00-job-stage.Abc12345",ListenerSHA:strings.Repeat("a",64)}
 want:=nativeJITBootstrapExpectation{binding:b,poolID:12,
  serverURL:"https://service.invalid/runner",credential:nativeJITCredentialExpectation{scheme:"OAuthAccessToken"}}
 settings:=`{"AgentId":5,"AgentName":"fleet-p00-jit-0123456789abcdef01234567","PoolId":12,"WorkFolder":"_work","Ephemeral":true,"DisableUpdate":true,"ServerUrl":"https://service.invalid/runner"}`
 credential:=`{"Scheme":"OAuthAccessToken","Data":{"token":"synthetic-only"}}`
 rsaFixture:=nativeJITSyntheticRSAFixture(t)
 rsaRaw,err:=json.Marshal(rsaFixture);if err!=nil{t.Fatal("synthetic fixture")}
 encode:=func(m map[string]string)string{
  encoded:=map[string]string{}
  for n,v:=range m{encoded[n]=base64.StdEncoding.EncodeToString([]byte(v))}
  raw,err:=json.Marshal(encoded);if err!=nil{t.Fatal("synthetic envelope")}
  return base64.StdEncoding.EncodeToString(raw)
 }
 for _,tc:=range []struct{name string;edit func(map[string]string,*nativeJITBootstrapExpectation);failure string}{
  {"valid",nil,""},
  {"wrong runner",func(m map[string]string,w *nativeJITBootstrapExpectation){w.binding.RunnerID++},"settings"},
  {"wrong pool",func(m map[string]string,w *nativeJITBootstrapExpectation){w.poolID++},"settings"},
  {"wrong server",func(m map[string]string,w *nativeJITBootstrapExpectation){w.serverURL="https://other.invalid/runner"},"settings"},
  {"missing endpoint expectation",func(m map[string]string,w *nativeJITBootstrapExpectation){w.serverURL=""},"settings"},
  {"unknown field",func(m map[string]string,w *nativeJITBootstrapExpectation){m[".runner"]=strings.TrimSuffix(settings,"}")+`,"MonitorSocketAddress":"synthetic"}`},"settings"},
  {"explicit empty v2",func(m map[string]string,w *nativeJITBootstrapExpectation){m[".runner"]=strings.TrimSuffix(settings,"}")+`,"ServerUrlV2":""}`},""},
  {"unexpected v2",func(m map[string]string,w *nativeJITBootstrapExpectation){m[".runner"]=strings.TrimSuffix(settings,"}")+`,"ServerUrlV2":"https://service.invalid/v2"}`},"settings"},
  {"expected v2",func(m map[string]string,w *nativeJITBootstrapExpectation){w.serverURLV2="https://service.invalid/v2";m[".runner"]=strings.TrimSuffix(settings,"}")+`,"ServerUrlV2":"https://service.invalid/v2"}`},""},
  {"v2 only",func(m map[string]string,w *nativeJITBootstrapExpectation){w.serverURL="";w.serverURLV2="https://service.invalid/v2";m[".runner"]=strings.Replace(settings,`"ServerUrl":"https://service.invalid/runner"`,`"ServerUrlV2":"https://service.invalid/v2"`,1)},""},
  {"null URL",func(m map[string]string,w *nativeJITBootstrapExpectation){m[".runner"]=strings.TrimSuffix(settings,"}")+`,"ServerUrlV2":null}`},"settings"},
  {"sandbox URL",func(m map[string]string,w *nativeJITBootstrapExpectation){w.githubURL="https://github.com/jason22432150/ci-fleet-sandbox";m[".runner"]=strings.TrimSuffix(settings,"}")+`,"GitHubUrl":"https://github.com/jason22432150/ci-fleet-sandbox"}`},""},
  {"wrong repo even if expected",func(m map[string]string,w *nativeJITBootstrapExpectation){w.githubURL="https://github.com/other/repo";m[".runner"]=strings.TrimSuffix(settings,"}")+`,"GitHubUrl":"https://github.com/other/repo"}`},"settings"},
  {"invalid HTTPS even if expected",func(m map[string]string,w *nativeJITBootstrapExpectation){w.serverURL="http://service.invalid/runner";m[".runner"]=strings.Replace(settings,"https:","http:",1)},"settings"},
  {"ambiguous OAuth migration fallback",func(m map[string]string,w *nativeJITBootstrapExpectation){
   w.credential=nativeJITCredentialExpectation{scheme:"OAuth",authorizationURL:"https://service.invalid/authorize",authorizationURLV2:"https://service.invalid/v2",endpointURL:"https://service.invalid/authorize"}
   m[".credentials"]=`{"Scheme":"OAuth","Data":{"clientId":"synthetic","authorizationUrl":"https://service.invalid/authorize","authorizationUrlV2":"https://service.invalid/v2"}}`
  },"credential"},
  {"explicit OAuth migration endpoint",func(m map[string]string,w *nativeJITBootstrapExpectation){
   w.credential=nativeJITCredentialExpectation{scheme:"OAuth",authorizationURL:"https://service.invalid/authorize",authorizationURLV2:"https://service.invalid/v2",endpointURL:"https://service.invalid/token"}
   m[".credentials"]=`{"Scheme":"OAuth","Data":{"clientId":"synthetic","authorizationUrl":"https://service.invalid/authorize","authorizationUrlV2":"https://service.invalid/v2","oauthEndpointUrl":"https://service.invalid/token"}}`
  },""},
  {"wrong credential",func(m map[string]string,w *nativeJITBootstrapExpectation){m[".credentials"]="synthetic-only"},"credential"},
  {"wrong scheme",func(m map[string]string,w *nativeJITBootstrapExpectation){w.credential.scheme="OAuth"},"credential"},
  {"wrong RSA",func(m map[string]string,w *nativeJITBootstrapExpectation){m[".credentials_rsaparams"]="{}"},"RSA"},
  {"missing RSA",func(m map[string]string,w *nativeJITBootstrapExpectation){delete(m,".credentials_rsaparams")},"layout"},
  {"extra file",func(m map[string]string,w *nativeJITBootstrapExpectation){m[".env"]="synthetic"},"layout"},
  {"disabled update missing",func(m map[string]string,w *nativeJITBootstrapExpectation){m[".runner"]=strings.Replace(settings,`"DisableUpdate":true`,`"DisableUpdate":false`,1)},"layout"},
 }{t.Run(tc.name,func(t *testing.T){
  m:=map[string]string{".runner":settings,".credentials":credential,".credentials_rsaparams":string(rsaRaw)}
  expected:=want
  if tc.edit!=nil{tc.edit(m,&expected)}
  err:=reviewNativeJITBootstrap(encode(m),expected)
  if tc.failure==""{if err!=nil{t.Fatal("valid synthetic bootstrap denied")};return}
  if err==nil||err.Error()!="native JIT bootstrap "+tc.failure+" not verified"{t.Fatal("unexpected bootstrap classification")}
 })}
 if err:=reviewNativeJITBootstrap("invalid",want);err==nil||err.Error()!="native JIT bootstrap layout not verified"{t.Fatal("invalid envelope accepted")}
}
