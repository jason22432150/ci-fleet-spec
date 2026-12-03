//go:build darwin || linux

package poc

import (
 "context"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestNativeVersionOnlyPublicationProtocol(t *testing.T){
 for _,versionOnly:=range []bool{false,true}{
  parent,err:=filepath.EvalSymlinks(t.TempDir());if err!=nil{t.Fatal(err)}
  if os.Chmod(parent,0700)!=nil{t.Fatal("fixture")}
  ctx:=context.Background()
  const stage="p00-job-stage.Version1"
  digest:=strings.Repeat("a",64)
  owner:=nativeRuntimeOwner{502,20}
  uid:=os.Geteuid()
  if reserveNativeRuntimePublicationKind(ctx,parent,stage,digest,owner,uid,versionOnly)!=nil{t.Fatal("reservation")}
  if verifyNativeRuntimePublicationKind(ctx,parent,stage,digest,owner,uid,versionOnly)!=nil{t.Fatal("matching protocol denied")}
  if verifyNativeRuntimePublicationKind(ctx,parent,stage,digest,owner,uid,!versionOnly)==nil{t.Fatal("cross protocol accepted")}
  if reserveNativeRuntimePublicationKind(ctx,parent,stage,digest,owner,uid,!versionOnly)==nil{t.Fatal("cross protocol replay accepted")}
  if verifyNativeRuntimePublicationKind(ctx,parent,stage,digest,owner,uid,versionOnly)!=nil{t.Fatal("reservation changed")}
 }
}
