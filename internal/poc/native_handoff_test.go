package poc

import (
	"errors"
	"bufio"
	"reflect"
	"strings"
	"testing"
)

type failingHandoffReader struct{}
func(failingHandoffReader)Read([]byte)(int,error){return 0,errors.New("synthetic read failure")}

func TestNativeHandoffRead(t *testing.T){
	for _,tc:=range []struct{name,input string;want bool}{
		{"probe",NativeProbeValue,true},
		{"opaque","YWJjZA==",true},
		{"empty","",false},
		{"newline","test\n",false},
		{"space","test data",false},
		{"nul","test\x00",false},
		{"unicode","測試",false},
		{"limit",strings.Repeat("a",maxHandoffBytes),true},
		{"oversize",strings.Repeat("a",maxHandoffBytes+1),false},
	}{
		t.Run(tc.name,func(t *testing.T){
			v,err:=ReadNativeHandoff(strings.NewReader(tc.input))
			if (err==nil)!=tc.want || (tc.want && v!=tc.input) || (!tc.want && v!=""){t.Fatal("unexpected handoff result")}
		})
	}
	if _,err:=ReadNativeHandoff(failingHandoffReader{});err==nil{t.Fatal("read error accepted")}
}
func TestNativeHandoffEnvironment(t *testing.T){
	t.Setenv("GITHUB_TOKEN","synthetic-manager-secret")
	t.Setenv("SSH_AUTH_SOCK","synthetic-manager-socket")
	want:=[]string{"HOME=/Users/cifleet","USER=cifleet","LOGNAME=cifleet","PATH=/usr/bin:/bin:/usr/sbin:/sbin",NativeHandoffKey+"="+NativeProbeValue}
	if !reflect.DeepEqual(NativeRunnerEnv(NativeProbeValue),want){t.Fatal("environment not exact allowlist")}
}

func TestNativeStopFrame(t *testing.T){
 for _,tc:=range []struct{input string;want bool}{
  {NativeStopFrame,true},{NativeStopFrame+"extra",true},{"",false},{"P00_STOP_V2",false},{"P00_STOP_V1\n",false},{"\n",false},{strings.Repeat("x",10000)+"\n",false},
 }{if ReadNativeStop(bufio.NewReaderSize(strings.NewReader(tc.input),128))!=tc.want{t.Fatal("unexpected stop frame decision")}}
}
