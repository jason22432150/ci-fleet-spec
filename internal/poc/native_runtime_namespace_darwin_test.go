//go:build darwin

package poc

import (
 "context"
 "testing"
)

func TestNativePrivateRuntimeNamespaceHostGuard(t *testing.T){
 if _,err:=PrepareNativePrivateRuntimeNamespace(context.Background(),"invalid",nil,502,20);err==nil{t.Fatal("invalid invocation")}
 if _,err:=PrepareNativePrivateRuntimeNamespace(context.Background(),"p00-job-stage.Abc12345",nil,0,0);err==nil{t.Fatal("invalid identity")}
}
