package poc

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPinnedRunnerPackage(t *testing.T){
	for _,tc:=range []struct{os,arch,asset string;size int64}{
		{"darwin","arm64","osx-arm64",128748638},
		{"darwin","amd64","osx-x64",132966038},
		{"linux","amd64","linux-x64",228071396},
		{"windows","amd64","win-x64",104210683},
	}{
		p,err:=PinnedRunnerPackage(tc.os,tc.arch)
		if err!=nil || p.Size!=tc.size || p.Version!=RunnerVersion || !strings.Contains(p.Filename,tc.asset) || p.URL!="https://github.com/actions/runner/releases/download/v"+RunnerVersion+"/"+p.Filename{t.Fatal("unexpected package metadata")}
		d,err:=hex.DecodeString(p.SHA256)
		if err!=nil || len(d)!=sha256.Size{t.Fatal("invalid digest")}
	}
	if _,err:=PinnedRunnerPackage("linux","arm64");err==nil{t.Fatal("unplanned platform accepted")}
}
func TestRunnerArchiveBytes(t *testing.T){
	data:="test archive"
	sum:=sha256.Sum256([]byte(data))
	p:=RunnerPackage{Size:int64(len(data)),SHA256:hex.EncodeToString(sum[:])}
	for _,tc:=range []struct{name,body string;want bool}{
		{"valid",data,true},
		{"corrupt","Test archive",false},
		{"short","test",false},
		{"oversize",data+"x",false},
	}{
		t.Run(tc.name,func(t *testing.T){
			if (verifyRunnerBytes(strings.NewReader(tc.body),p)==nil)!=tc.want{t.Fatal("unexpected checksum result")}
		})
	}
	p.SHA256="not a digest"
	if verifyRunnerBytes(strings.NewReader(data),p)==nil{t.Fatal("invalid metadata accepted")}
}
func TestRunnerArchiveFile(t *testing.T){
	dir:=t.TempDir()
	data:=[]byte("test archive")
	sum:=sha256.Sum256(data)
	p:=RunnerPackage{Size:int64(len(data)),SHA256:hex.EncodeToString(sum[:])}
	path:=filepath.Join(dir,"archive")
	if err:=os.WriteFile(path,data,0600);err!=nil{t.Fatal(err)}
	if err:=verifyRunnerFile(path,p);err!=nil{t.Fatal(err)}
	if verifyRunnerFile(dir,p)==nil || verifyRunnerFile(filepath.Join(dir,"missing"),p)==nil{t.Fatal("non-file accepted")}
	link:=filepath.Join(dir,"link")
	if err:=os.Symlink(path,link);err==nil && verifyRunnerFile(link,p)==nil{t.Fatal("symlink accepted")}
	if err:=os.WriteFile(path,[]byte("Test archive"),0600);err!=nil{t.Fatal(err)}
	if verifyRunnerFile(path,p)==nil{t.Fatal("corrupt file accepted")}
}
