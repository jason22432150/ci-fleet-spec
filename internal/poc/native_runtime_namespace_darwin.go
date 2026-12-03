//go:build darwin

package poc

import (
 "context"
 "errors"
 "io"
 "os"
 "path/filepath"
 "runtime"
 "syscall"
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
 for d:=parent;;d=filepath.Dir(d){
  info,err:=os.Lstat(d)
  if err!=nil || !info.IsDir() || info.Mode().Perm()&0022!=0{return NativeSealedPayload{},deny}
  st,ok:=info.Sys().(*syscall.Stat_t)
  if !ok || st.Uid!=0 || (d==parent && info.Mode()!=os.ModeDir|0755){return NativeSealedPayload{},deny}
  // Strict empty ACL policy for the new namespace. No allow ACE or
  // inherited ACE. Do not modify any existing ancestor on failure.
  if !inspectNativeRuntimeACL(ctx,d,"cifleet",""){return NativeSealedPayload{},deny}
  if d=="/"{break}
 }
 p,err:=PinnedRunnerPackage("darwin","amd64")
 if err!=nil{return NativeSealedPayload{},deny}
 return reserveNativeRuntimeNamespace(ctx,parent,stage,archive,p,0,owner)
}
