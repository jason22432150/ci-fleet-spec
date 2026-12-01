package sdk

import (
 "encoding/json"
 "errors"
 "fmt"
 "net/http"

 "github.com/actions/scaleset"
)

// Used only under the bootstrap parent's mutex. The endpoint and bearer
// are inherited from the authenticated registration exchange, not user input.
// This narrow adapter cannot dispatch, open sessions, create JITs or delete.
type jobCreationGate struct {
 next http.RoundTripper
 base,admin,label string
 createSent,getSent,verified bool
 id int
}

func plannedJobSet(label string)*scaleset.RunnerScaleSet{
 return &scaleset.RunnerScaleSet{Name:label,RunnerGroupID:1,RunnerSetting:scaleset.RunnerSetting{DisableUpdate:true},Labels:[]scaleset.Label{{Name:label,Type:"System"}}}
}

func(g *jobCreationGate)matches(s *scaleset.RunnerScaleSet)bool{
 return s!=nil && s.ID>0 && s.Name==g.label && s.RunnerGroupID==1 &&
  s.RunnerSetting.DisableUpdate && len(s.Labels)==1 &&
  s.Labels[0].Name==g.label && s.Labels[0].Type=="System"
}

func(g *jobCreationGate)roundTrip(r *http.Request)(*http.Response,error){
 deny:=errors.New("set creation request denied or outcome unknown; retain reservation")
 if !safeJobRequest(r) || !exactHeader(r.Header,"Authorization","Bearer "+g.admin){return nil,deny}
 creating:=r.Method=="POST" && r.URL.String()==g.base+serviceSetPath+"?api-version=6.0-preview"
 if creating{
  expected,_:=json.Marshal(plannedJobSet(g.label))
  if g.createSent || !exactHeader(r.Header,"Content-Type","application/json") || !exactBody(r,expected){return nil,deny}
  g.createSent=true
  r.GetBody=nil
 }else{
  if g.id<=0 || g.getSent || r.Method!="GET" ||
   r.URL.String()!=fmt.Sprintf("%s%s/%d?api-version=6.0-preview",g.base,serviceSetPath,g.id) ||
   !exactBody(r,nil){return nil,deny}
  g.getSent=true
 }
 resp,err:=g.next.RoundTrip(r)
 if err!=nil || resp==nil || resp.StatusCode!=200{
  if resp!=nil && resp.Body!=nil{_ = resp.Body.Close()}
  return nil,deny
 }
 var raw json.RawMessage
 var set scaleset.RunnerScaleSet
 if !boundedJobResponse(resp,1<<20,&raw) || json.Unmarshal(raw,&set)!=nil || !g.matches(&set){
  if resp.Body!=nil{_ = resp.Body.Close()}
  return nil,deny
 }
 if creating{
  g.id=set.ID
 }else{
  if set.ID!=g.id || !completeAdmissionStatistics(raw) ||
   set.Statistics==nil || *set.Statistics!=(scaleset.RunnerScaleSetStatistic{}){
   _ = resp.Body.Close()
   return nil,deny
  }
  g.verified=true
 }
 return resp,nil
}
