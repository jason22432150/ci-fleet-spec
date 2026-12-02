package poc

import (
 "archive/tar"
 "bytes"
 "compress/gzip"
 "crypto/sha256"
 "encoding/hex"
 "testing"
)

func linkManifestFixture(t *testing.T,links map[string]string,extra string)(*RunnerTreeManifest,error){
 t.Helper()
 var buf bytes.Buffer
 gz:=gzip.NewWriter(&buf);tw:=tar.NewWriter(gz)
 add:=func(h *tar.Header,body string){
  t.Helper();if err:=tw.WriteHeader(h);err!=nil{t.Fatal(err)}
  if body!=""{if _,err:=tw.Write([]byte(body));err!=nil{t.Fatal(err)}}
 }
 for _,name:=range []string{listenerArchivePath,"lib/data","other/data"}{
  add(&tar.Header{Name:name,Typeflag:tar.TypeReg,Mode:0755,Size:4},"data")
 }
 for name,target:=range links{add(&tar.Header{Name:name,Typeflag:tar.TypeSymlink,Mode:0755,Linkname:target},"")}
 if extra!=""{add(&tar.Header{Name:extra,Typeflag:tar.TypeReg,Mode:0644,Size:4},"data")}
 if tw.Close()!=nil || gz.Close()!=nil{t.Fatal("fixture")}
 raw:=buf.Bytes();sum:=sha256.Sum256(raw)
 return deriveRunnerManifest(bytes.NewReader(raw),RunnerPackage{Size:int64(len(raw)),SHA256:hex.EncodeToString(sum[:])})
}
func TestNativeRunnerLinkManifest(t *testing.T){
 for _,tc:=range []struct{name string;links map[string]string;extra string;want bool}{
  {"relative",map[string]string{"bin/alias":"Runner.Listener"},"",true},
  {"parent relative",map[string]string{"bin/alias":"../lib/data"},"",true},
  {"directory alias",map[string]string{"bin/alias":"../lib"},"",true},
  {"chain",map[string]string{"bin/alias":"next","bin/next":"../lib/data"},"",true},
  {"directory traversal",map[string]string{"bin/alias":"../lib","bin/next":"alias/data"},"",true},
  {"absolute",map[string]string{"bin/alias":"/etc/passwd"},"",false},
  {"escape",map[string]string{"bin/alias":"../../lib/data"},"",false},
  {"missing",map[string]string{"bin/alias":"missing"},"",false},
  {"case mismatch",map[string]string{"bin/alias":"../LIB/data"},"",false},
  {"self",map[string]string{"bin/alias":"alias"},"",false},
  {"chain cycle",map[string]string{"bin/alias":"next","bin/next":"alias"},"",false},
  {"directory cycle",map[string]string{"lib/alias":"../other","other/alias":"../lib"},"",false},
  {"ancestor cycle",map[string]string{"lib/alias":"."},"",false},
  {"file traversal",map[string]string{"bin/alias":"Runner.Listener/../Runner.Listener"},"",false},
  {"link parent entry",map[string]string{"bin/alias":"../lib"},"bin/alias/extra",false},
  {"root alias",map[string]string{"bin/alias":".."},"",false},
 }{t.Run(tc.name,func(t *testing.T){
  m,err:=linkManifestFixture(t,tc.links,tc.extra)
  if (err==nil)!=tc.want || (m!=nil)!=tc.want{t.Fatal("link manifest decision")}
 })}
}
