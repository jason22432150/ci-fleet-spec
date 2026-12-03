package poc

import (
 "bytes"
 "encoding/json"
 "errors"
 "path"
)

const NativeSupervisorLaunchMode="-supervise-native"
const NativeLaunchWireLimit=1024

// Canonical nonsecret wire for the protected runtime slot. The legacy
// runner-owned preparation stage is evidence only, never a launch path.
// Shape is not authority to launch.
func NativeProtectedRuntimeStage(b NativeJobBinding)(string,error){
 if !b.Valid(){return "",errors.New("native runtime stage invalid")}
 return path.Join(NativeSupervisorRuntimeRoot,b.Stage),nil
}
func NativeSupervisorLaunchArgs(b NativeJobBinding)([]string,error){
 deny:=errors.New("native invocation invalid")
 if !b.Valid(){return nil,deny}
 raw,err:=json.Marshal(b)
 if err!=nil || len(raw)>NativeLaunchWireLimit{return nil,deny}
 stage,err:=NativeProtectedRuntimeStage(b)
 if err!=nil{return nil,deny}
 return []string{NativeSupervisorLaunchMode,stage,string(raw)},nil
}
func ParseNativeSupervisorLaunchArgs(args []string)(NativeJobBinding,error){
 deny:=errors.New("native invocation invalid")
 var b NativeJobBinding
 if len(args)!=3 || args[0]!=NativeSupervisorLaunchMode || len(args[2])>NativeLaunchWireLimit ||
  json.Unmarshal([]byte(args[2]),&b)!=nil{return NativeJobBinding{},deny}
 expected,err:=NativeSupervisorLaunchArgs(b)
 if err!=nil || args[1]!=expected[1] || args[2]!=expected[2]{return NativeJobBinding{},deny}
 return b,nil
}
func EncodeNativeLaunchApproval(a NativeLaunchApproval)([]byte,error){
 deny:=errors.New("native approval encoding invalid")
 if !a.Binding.Valid(){return nil,deny}
 raw,err:=json.Marshal(a)
 if err!=nil || len(raw)+1>NativeLaunchWireLimit{return nil,deny}
 return append(raw,'\n'),nil
}
func DecodeNativeLaunchApproval(raw []byte)(NativeLaunchApproval,error){
 deny:=errors.New("native approval encoding invalid")
 var a NativeLaunchApproval
 if len(raw)>NativeLaunchWireLimit || json.Unmarshal(raw,&a)!=nil{return NativeLaunchApproval{},deny}
 canonical,err:=EncodeNativeLaunchApproval(a)
 if err!=nil || !bytes.Equal(raw,canonical){return NativeLaunchApproval{},deny}
 return a,nil
}
