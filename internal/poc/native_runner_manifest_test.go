package poc

import (
 "archive/tar"
 "bytes"
 "crypto/sha256"
 "encoding/hex"
 "testing"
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
