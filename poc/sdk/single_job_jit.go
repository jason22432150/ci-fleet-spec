package sdk

import (
 "crypto/sha256"
 "encoding/json"
 "errors"
 "fmt"
 "net/http"
 "strings"

 "github.com/actions/scaleset"
 "github.com/jason22432150/ci-fleet-spec/internal/poc"
)

const jobRunnerPath="/_apis/distributedtask/pools/0/agents"
const jobJITMax=65536

// Serialized by the bootstrap parent. One exact name lookup, JIT POST
// and ID lookup only. No deletion, process launch or session operations.
type jobJITGate struct{
 next http.RoundTripper
 base,admin,label,name string
 setID,id int
 absentSent,absentOK,jitSent,refSent,refOK bool
 digest [32]byte
}

func(g *jobJITGate)acceptSet(raw []byte)bool{
 var s scaleset.RunnerScaleSet
 plan:=jobCreationGate{label:g.label}
 return json.Unmarshal(raw,&s)==nil && plan.matches(&s) && s.ID==g.setID &&
  completeAdmissionStatistics(raw) && s.Statistics!=nil &&
  *s.Statistics==(scaleset.RunnerScaleSetStatistic{TotalAcquiredJobs:1})
}
func(g *jobJITGate)matchesRef(r *scaleset.RunnerReference)bool{
 return r!=nil && r.ID>0 && r.Name==g.name && r.RunnerScaleSetID==g.setID
}
func validJobJIT(v string)bool{
 if len(v)==0 || len(v)>jobJITMax || v==poc.NativeProbeValue{return false}
 _,err:=poc.ReadNativeHandoff(strings.NewReader(v))
 return err==nil
}
func(g *jobJITGate)settings()*scaleset.RunnerScaleSetJitRunnerSetting{
 return &scaleset.RunnerScaleSetJitRunnerSetting{Name:g.name,WorkFolder:"_work"}
}
func(g *jobJITGate)roundTrip(r *http.Request)(*http.Response,error){
 deny:=errors.New("JIT transport denied or outcome unknown; retain resources")
 if !safeJobRequest(r) || !exactHeader(r.Header,"Authorization","Bearer "+g.admin){return nil,deny}
 version:="?api-version=6.0-preview"
 nameURL:=g.base+jobRunnerPath+"?agentName="+g.name+"&api-version=6.0-preview"
 jitURL:=fmt.Sprintf("%s%s/%d/generatejitconfig%s",g.base,serviceSetPath,g.setID,version)
 refURL:=fmt.Sprintf("%s%s/%d%s",g.base,jobRunnerPath,g.id,version)
 kind:=0
 switch{
 case r.Method=="GET" && r.URL.String()==nameURL && !g.absentSent && exactBody(r,nil):
  g.absentSent=true;kind=1
 case r.Method=="POST" && r.URL.String()==jitURL && g.absentOK && !g.jitSent:
  expected,_:=json.Marshal(g.settings())
  if !exactHeader(r.Header,"Content-Type","application/json") || !exactBody(r,expected){return nil,deny}
  g.jitSent=true;r.GetBody=nil;kind=2
 case r.Method=="GET" && r.URL.String()==refURL && g.id>0 && !g.refSent && exactBody(r,nil):
  g.refSent=true;kind=3
 default:return nil,deny
 }
 resp,err:=g.next.RoundTrip(r)
 if err!=nil || resp==nil || resp.StatusCode!=200{
  if resp!=nil && resp.Body!=nil{_ = resp.Body.Close()}
  return nil,deny
 }
 ok:=false
 switch kind{
 case 1:
  var list struct{Count *int;Value []json.RawMessage}
  ok=boundedJobResponse(resp,65536,&list) && list.Count!=nil && *list.Count==0 && list.Value!=nil && len(list.Value)==0
  g.absentOK=ok
 case 2:
  var result scaleset.RunnerScaleSetJitRunnerConfig
  ok=boundedJobResponse(resp,1<<20,&result) && g.matchesRef(result.Runner) && validJobJIT(result.EncodedJITConfig)
  if ok{g.id=result.Runner.ID;g.digest=sha256.Sum256([]byte(result.EncodedJITConfig))}
 case 3:
  var ref scaleset.RunnerReference
  ok=boundedJobResponse(resp,65536,&ref) && g.matchesRef(&ref) && ref.ID==g.id
  g.refOK=ok
 }
 if !ok{if resp.Body!=nil{_ = resp.Body.Close()};return nil,deny}
 return resp,nil
}
