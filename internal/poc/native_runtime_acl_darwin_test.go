//go:build darwin

package poc

import (
 "context"
 "strings"
 "testing"
)

func TestNativeRuntimeACLContract(t *testing.T){
 const plain="drwx------  2 root wheel 64 Dec 3 00:00 fixture\n"
 const marked="drwx------+ 2 root wheel 64 Dec 3 00:00 fixture\n"
 const ace=" 0: user:daemon allow list,search,readattr,readextattr,readsecurity\n"
 for _,tc:=range []struct{name,raw,account,rights string;valid bool}{
  {"no ACL",plain,"daemon","",true},
  {"exact",marked+ace,"daemon",nativeRuntimeListRights,true},
  {"reordered",marked+" 0: user:daemon allow search,list,readsecurity,readattr,readextattr\n","daemon",nativeRuntimeListRights,true},
  {"delete",marked+" 0: user:daemon allow delete\n","daemon","delete",true},
  {"missing marker",plain+ace,"daemon",nativeRuntimeListRights,false},
  {"unexpected ACL",marked+ace,"daemon","",false},
  {"missing ACE",marked,"daemon",nativeRuntimeListRights,false},
  {"foreign user",marked+ace,"cifleet",nativeRuntimeListRights,false},
  {"extra ACE",marked+ace+" 1: group:staff allow list\n","daemon",nativeRuntimeListRights,false},
  {"extra right",marked+" 0: user:daemon allow list,search,readattr,readextattr,readsecurity,add_file\n","daemon",nativeRuntimeListRights,false},
  {"duplicate right",marked+" 0: user:daemon allow list,list,readattr,readextattr,readsecurity\n","daemon",nativeRuntimeListRights,false},
  {"inherit",marked+" 0: user:daemon allow delete,file_inherit\n","daemon","delete",false},
  {"deny",marked+" 0: user:daemon deny delete\n","daemon","delete",false},
  {"wrong index",marked+" 1: user:daemon allow delete\n","daemon","delete",false},
  {"truncated",strings.TrimSuffix(marked+ace,"\n"),"daemon",nativeRuntimeListRights,false},
  {"oversize",strings.Repeat("x",nativeRuntimeACLMax+1),"daemon","",false},
 }{t.Run(tc.name,func(t *testing.T){if nativeRuntimeACLMatches(tc.raw,tc.account,tc.rights)!=tc.valid{t.Fatal("ACL contract mismatch")}})}
}
func TestNativeRuntimeACLHostGuard(t *testing.T){
 if configureNativeRuntimeACL(context.Background(),nil,NativeSupervisorEvidenceRoot,"runtime","cifleet",nativeRuntimeOwner{502,20})==nil{t.Fatal("shared evidence accepted")}
 if configureNativeRuntimeACL(context.Background(),nil,"/tmp","runtime","other",nativeRuntimeOwner{502,20})==nil{t.Fatal("arbitrary account/path accepted")}
}

func TestNativeRuntimeACLFailureGuard(t *testing.T){
 ctx,cancel:=context.WithCancel(context.Background());cancel()
 err:=configureNativeRuntimeACLAt(ctx,nil,"/untrusted/runtime","/untrusted/evidence","invalid","other",nativeRuntimeOwner{},nil)
 if err!=nativeRuntimeACLFailure("guard"){t.Fatal("expected fixed guard failure")}
 if err.Error()!="runtime ACL candidate not verified (guard); retain reservation"{t.Fatal("unexpected diagnostic")}
}
