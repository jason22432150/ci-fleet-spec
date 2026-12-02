package poc

import (
 "archive/tar"
 "bytes"
 "compress/gzip"
 "crypto/sha256"
 "encoding/hex"
 "testing"
)
type listenerTarFixture struct{
 name string
 kind byte
 body string
 mode int64
}
func listenerFixtureArchive(t *testing.T,entries []listenerTarFixture)[]byte{
 t.Helper()
 var buf bytes.Buffer
 gz:=gzip.NewWriter(&buf);tw:=tar.NewWriter(gz)
 for _,entry:=range entries{
  h:=&tar.Header{Name:entry.name,Typeflag:entry.kind,Mode:entry.mode,Size:int64(len(entry.body))}
  if entry.kind==tar.TypeSymlink || entry.kind==tar.TypeLink{h.Linkname="other";h.Size=0}
  if err:=tw.WriteHeader(h);err!=nil{t.Fatal(err)}
  if h.Size>0{if _,err:=tw.Write([]byte(entry.body));err!=nil{t.Fatal(err)}}
 }
 if tw.Close()!=nil || gz.Close()!=nil{t.Fatal("archive fixture")}
 return buf.Bytes()
}
func TestPinnedListenerArchiveDigest(t *testing.T){
 valid:=listenerTarFixture{listenerArchivePath,tar.TypeReg,"listener fixture",0755}
 prefix:=valid;prefix.name="./"+listenerArchivePath
 alias:=valid;alias.name="bin/../bin/Runner.Listener"
 casing:=valid;casing.name="BIN/Runner.Listener"
 nonexec:=valid;nonexec.mode=0644
 empty:=valid;empty.body=""
 other:=listenerTarFixture{"other",tar.TypeReg,"data",0644}
 sum:=sha256.Sum256([]byte(valid.body));wantDigest:=hex.EncodeToString(sum[:])
 for _,tc:=range []struct{name string;entries []listenerTarFixture;change string;want bool}{
  {"valid",[]listenerTarFixture{other,valid},"",true},
  {"dot prefix",[]listenerTarFixture{prefix},"",true},
  {"missing",[]listenerTarFixture{other},"",false},
  {"duplicate",[]listenerTarFixture{valid,prefix},"",false},
  {"path alias",[]listenerTarFixture{alias},"",false},
  {"case alias",[]listenerTarFixture{casing},"",false},
  {"symlink",[]listenerTarFixture{{listenerArchivePath,tar.TypeSymlink,"",0755}},"",false},
  {"hardlink",[]listenerTarFixture{{listenerArchivePath,tar.TypeLink,"",0755}},"",false},
  {"not executable",[]listenerTarFixture{nonexec},"",false},
  {"empty listener",[]listenerTarFixture{empty},"",false},
  {"wrong pinned hash",[]listenerTarFixture{valid},"hash",false},
  {"wrong pinned size",[]listenerTarFixture{valid},"size",false},
  {"truncated gzip",[]listenerTarFixture{valid},"truncate",false},
  {"trailing compressed byte",[]listenerTarFixture{valid},"trailing",false},
  {"second member",[]listenerTarFixture{valid},"member",false},
  {"actual production pin rejects fixture",[]listenerTarFixture{valid},"production",false},
 }{t.Run(tc.name,func(t *testing.T){
  raw:=listenerFixtureArchive(t,tc.entries)
  switch tc.change{
  case "truncate":raw=raw[:len(raw)-4]
  case "trailing":raw=append(raw,1)
  case "member":raw=append(raw,listenerFixtureArchive(t,[]listenerTarFixture{other})...)
  }
  h:=sha256.Sum256(raw)
  p:=RunnerPackage{Size:int64(len(raw)),SHA256:hex.EncodeToString(h[:])}
  if tc.change=="hash"{p.SHA256=wantDigest}
  if tc.change=="size"{p.Size++}
  var digest string;var err error
  if tc.change=="production"{digest,err=DerivePinnedMacX64ListenerDigest(bytes.NewReader(raw))}else{digest,err=deriveListenerArchiveDigest(bytes.NewReader(raw),p)}
  if (err==nil)!=tc.want || (tc.want && digest!=wantDigest) || (!tc.want && digest!=""){t.Fatal("unexpected archive verification")}
 })}
}
