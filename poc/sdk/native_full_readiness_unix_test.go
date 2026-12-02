//go:build darwin || linux

package sdk

import "testing"

func TestNativeProtectedACLText(t *testing.T){
 header:="drwx------  2 root admin 64 Dec 2 00:00 /fixed\n"
 for _,tc:=range []struct{name,raw string;want bool}{
  {"plain",header,true},
  {"deny",header+" 0: group:everyone deny delete\n",true},
  {"allow",header+" 0: user:cifleet allow read\n",false},
  {"mixed",header+" 0: group:everyone deny delete\n 1: user:cifleet allow read\n",false},
  {"unknown",header+"unexpected\n",false},
  {"empty","",false},
  {"truncated",header[:len(header)-1],false},
 }{t.Run(tc.name,func(t *testing.T){if noAllowACL(tc.raw)!=tc.want{t.Fatal("ACL decision")}})}
}
