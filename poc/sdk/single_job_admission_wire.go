package sdk

import (
 "encoding/json"
 "errors"

 "github.com/actions/scaleset"
)

// Validate the initial wire envelope before SDK decoding can discard an
// unknown event. This pure proof is not yet wired into the live transport.
func decodeAdmissionWire(raw []byte)(*scaleset.RunnerScaleSetMessage,error){
 deny:=errors.New("invalid admission wire evidence")
 var w jobEventBatch
 if len(raw)>1<<20 || json.Unmarshal(raw,&w)!=nil || w.MessageID<=0 ||
 w.MessageType!="RunnerScaleSetJobMessages" || w.Statistics==nil{return nil,deny}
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
