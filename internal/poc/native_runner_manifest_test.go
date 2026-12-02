package poc

import (
 "archive/tar"
 "bytes"
 "crypto/sha256"
 "encoding/hex"
 "testing"
 "strings"
)
func manifestFixture(t *testing.T,entries []listenerTarFixture)(*RunnerTreeManifest,error){
 t.Helper()
 raw:=listenerFixtureArchive(t,entries)
 sum:=sha256.Sum256(raw)
 return deriveRunnerManifest(bytes.NewReader(raw),RunnerPackage{Size:int64(len(raw)),SHA256:hex.EncodeToString(sum[:])})
}
func TestNativeRunnerManifest(t *testing.T){
 listener:=listenerTarFixture{listenerArchivePath,tar.TypeReg,"listener",0755}
 for _,name:=range []string{"valid","dot prefix","explicit dir","duplicate","case collision","parent file","traversal","symlink","hardlink","missing listener","nonexec listener"}{t.Run(name,func(t *testing.T){
  entries:=[]listenerTarFixture{listener,{"bin/library",tar.TypeReg,"lib",0644}}
  switch name{
  case "dot prefix":entries[0].name="./"+listenerArchivePath
  case "explicit dir":entries=append(entries,listenerTarFixture{"bin/",tar.TypeDir,"",0755})
  case "duplicate":entries=append(entries,listener)
  case "case collision":entries[1].name="BIN/library"
  case "parent file":entries=append(entries,listenerTarFixture{"bin",tar.TypeReg,"file",0644})
  case "traversal":entries[1].name="../library"
  case "symlink":entries[1].kind=tar.TypeSymlink
  case "hardlink":entries[1].kind=tar.TypeLink
  case "missing listener":entries=entries[1:]
  case "nonexec listener":entries[0].mode=0644
  }
  m,err:=manifestFixture(t,entries)
  want:=name=="valid" || name=="dot prefix" || name=="explicit dir"
  if (err==nil)!=want{t.Fatal("manifest decision")}
  if want && (m.EntryCount()!=3 || m.ListenerDigest()==""){t.Fatal("manifest entries")}
 })}
}

func TestNativeRunnerManifestDiagnostics(t *testing.T){
 listener:=listenerTarFixture{listenerArchivePath,tar.TypeReg,"listener",0755}
 for _,tc:=range []struct{name string;entry listenerTarFixture;reason string}{
  {"symlink",listenerTarFixture{"private-marker",tar.TypeSymlink,"",0777},"symbolic link target missing, escaping, ambiguous or cyclic"},
  {"hardlink",listenerTarFixture{"private-marker",tar.TypeLink,"",0755},"unsupported entry type (entry=2 type=0x31"},
  {"metadata",listenerTarFixture{"private-marker",tar.TypeReg,"body",0000},"unsupported entry metadata (entry=2"},
  {"path",listenerTarFixture{"../private-marker",tar.TypeReg,"body",0644},"unsafe or unsupported path (entry=2"},
  {"absolute directory",listenerTarFixture{"/",tar.TypeDir,"",0755},"unsafe or unsupported path (entry=2"},
  {"duplicate",listener,"duplicate path, case collision or entry limit (entry=2"},
 }{t.Run(tc.name,func(t *testing.T){
  m,err:=manifestFixture(t,[]listenerTarFixture{listener,tc.entry})
  if m!=nil || err==nil || !strings.Contains(err.Error(),tc.reason) ||
   strings.Contains(err.Error(),"private-marker") || strings.Contains(err.Error(),listenerArchivePath){t.Fatal("diagnostic mismatch")}
 })}
}
