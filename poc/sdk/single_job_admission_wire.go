package sdk

import (
 "encoding/json"
 "errors"

 "github.com/actions/scaleset"
)

// Require every counter explicitly. A missing/null field must not silently
// become a zero value in the SDK's integer struct.
func completeAdmissionStatistics(raw []byte)bool{
 var envelope struct{Statistics map[string]*int `json:"statistics"`}
 if json.Unmarshal(raw,&envelope)!=nil{return false}
 for _,key:=range []string{"totalAvailableJobs","totalAcquiredJobs","totalAssignedJobs","totalRunningJobs","totalRegisteredRunners","totalBusyRunners","totalIdleRunners"}{
  if envelope.Statistics[key]==nil{return false}
 }
 return true
}

// Validate the initial authenticated wire envelope before SDK decoding can
// discard an unknown event. This strict P00 subset may reject real variants.
func decodeAdmissionWire(raw []byte)(*scaleset.RunnerScaleSetMessage,error){
 deny:=errors.New("invalid admission wire evidence")
 var w jobEventBatch
 if len(raw)>1<<20 || json.Unmarshal(raw,&w)!=nil || w.MessageID<=0 ||
 w.MessageType!="RunnerScaleSetJobMessages" || w.Statistics==nil || !completeAdmissionStatistics(raw){return nil,deny}
 var items []json.RawMessage
 if json.Unmarshal([]byte(w.Body),&items)!=nil || len(items)!=1{return nil,deny}
 var j scaleset.JobAvailable
 if json.Unmarshal(items[0],&j)!=nil || j.MessageType!=scaleset.MessageTypeJobAvailable ||
 j.RunnerRequestID<=0 || j.JobID=="" {return nil,deny}
 s:=w.Statistics
 if s.TotalAvailableJobs!=1 || s.TotalAcquiredJobs!=0 || s.TotalAssignedJobs!=0 ||
 s.TotalRunningJobs!=0 || s.TotalRegisteredRunners!=0 || s.TotalBusyRunners!=0 || s.TotalIdleRunners!=0{return nil,deny}
 return &scaleset.RunnerScaleSetMessage{MessageID:w.MessageID,Statistics:s,JobAvailableMessages:[]*scaleset.JobAvailable{&j}},nil
}
