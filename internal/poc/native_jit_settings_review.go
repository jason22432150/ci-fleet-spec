package poc

import (
 "bytes"
 "encoding/json"
 "errors"
 "strconv"
 "strings"
)

// Offline review of a nonsecret .runner settings fixture against an
// independently expected job binding and pool ID. Not a service-schema
// validator, credential parser, authorization, or live call site.
// PoolId is not the scale set ID; the caller must obtain its expected
// value separately. The explicit field requirement is conservative:
// upstream serialization may omit default values, including zero.
func reviewNativeJITRunnerSettings(raw []byte,b NativeJobBinding,expectedPoolID int32)error{
 deny:=errors.New("native JIT settings identity not verified")
 if !b.Valid() || expectedPoolID<0 || len(raw)==0 || len(raw)>65536{return deny}
 fields,ok:=nativeJITObject(bytes.TrimPrefix(raw,[]byte{0xef,0xbb,0xbf}))
 if !ok{return deny}
 if string(fields["AgentId"])!=strconv.Itoa(b.RunnerID) ||
  string(fields["PoolId"])!=strconv.FormatInt(int64(expectedPoolID),10) ||
  string(fields["Ephemeral"])!="true" ||
  string(fields["DisableUpdate"])!="true" ||
  string(fields["WorkFolder"])!="\"_work\""{return deny}
 var name string
 if json.Unmarshal(fields["AgentName"],&name)!=nil ||
  name!="fleet-p00-jit-"+strings.TrimPrefix(b.Label,"ci-fleet-p00-job-"){return deny}
 // These are only identity/workspace/update assertions. Other fields
 // (ServerUrl/V2, auth migration, credential scheme, RSA material, etc.)
 // remain unreviewed and cannot authorize pre-seeding or execution.
 return nil
}
