//go:build darwin

package poc

import (
 "context"
 "errors"
 "io"
 "os"
 "runtime"
)

// Credential-free private preparation only. The fixed runtime root must
// already have been provisioned by the operator; never create or chmod
// that root or its ancestors. Evidence remains under its separate root.
// The slot is NOT runnable as cifleet until a separate ACL publication
// procedure and effective-access verification have been reviewed.
func PrepareNativePrivateRuntimeNamespace(ctx context.Context,stage string,archive io.Reader,runnerUID,runnerGID int)(NativeSealedPayload,error){
 deny:=errors.New("private runtime namespace preparation denied")
 owner:=nativeRuntimeOwner{runnerUID,runnerGID}
 if runtime.GOARCH!="amd64" || os.Getuid()!=0 || os.Geteuid()!=0 ||
  !NativeStageNameValid(stage) || ctx.Err()!=nil || archive==nil ||
  !nativeRuntimeAccountMatches("cifleet",owner){return NativeSealedPayload{},deny}
 parent:=NativeSupervisorRuntimeRoot
 if !verifyNativeRuntimeAncestors(ctx,parent,0755){return NativeSealedPayload{},deny}
 p,err:=PinnedRunnerPackage("darwin","amd64")
 if err!=nil{return NativeSealedPayload{},deny}
 return reserveNativeRuntimeNamespace(ctx,parent,stage,archive,p,0,owner)
}
