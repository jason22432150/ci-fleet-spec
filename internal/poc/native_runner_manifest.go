package poc

import (
 "archive/tar"
 "bufio"
 "compress/gzip"
 "crypto/sha256"
 "encoding/hex"
 "fmt"
 "io"
 "path"
 "strings"
)

// Immutable in-memory manifest derived from the pinned compressed stream.
// Ordinary files, directories and verified internal relative symbolic links.
// Hard links/special files and ambiguous case/path aliases fail closed.
type RunnerTreeManifest struct{
 entries map[string]runnerTreeEntry
}
type runnerTreeEntry struct{
 dir bool
 size int64
 digest string
 executable bool
 link string // exact tar Linkname; never opened as file
}
func(m *RunnerTreeManifest)ListenerDigest()string{
 if m==nil{return ""}
 return m.entries[listenerArchivePath].digest
}
func(m *RunnerTreeManifest)EntryCount()int{
 if m==nil{return 0};return len(m.entries)
}
func DerivePinnedMacX64RunnerManifest(r io.Reader)(*RunnerTreeManifest,error){
 p,err:=PinnedRunnerPackage("darwin","amd64")
 if err!=nil{return nil,err}
 return deriveRunnerManifest(r,p)
}
func manifestName(name string,dir bool)(string,bool){
 if name=="" || strings.HasPrefix(name,"/"){return "",false}
 if strings.HasPrefix(name,"./"){name=name[2:]}
 if dir{name=strings.TrimSuffix(name,"/")}
 if name=="" || name=="."{return "",dir}
 if len(name)>1024 || strings.HasPrefix(name,"/") || path.Clean(name)!=name ||
  name==".." || strings.HasPrefix(name,"../"){return "",false}
 // Deliberately conservative ASCII names avoid Unicode normalization
 // ambiguity on case-insensitive macOS filesystems.
 for _,c:=range name{if c<32 || c>126 || c=='\\' || c==':'{return "",false}}
 return name,true
}
func deriveRunnerManifest(r io.Reader,p RunnerPackage)(*RunnerTreeManifest,error){
 // Diagnostics contain fixed reasons, numeric entry positions and metadata
 // only; never include untrusted archive names, body bytes or raw errors.
 fail:=func(reason string)(*RunnerTreeManifest,error){return nil,fmt.Errorf("pinned runner manifest not verified: %s",reason)}
 entryFail:=func(index int,h *tar.Header,reason string)(*RunnerTreeManifest,error){
  return nil,fmt.Errorf("pinned runner manifest not verified: %s (entry=%d type=0x%02x mode=%04o)",reason,index+1,h.Typeflag,h.Mode)
 }
 pin,err:=hex.DecodeString(p.SHA256)
 if r==nil || err!=nil || len(pin)!=sha256.Size || p.Size<=0 || p.Size>1<<30{return fail("invalid pin or input")}
 compressed:=&io.LimitedReader{R:r,N:p.Size+1}
 hash:=sha256.New()
 buffered:=bufio.NewReader(io.TeeReader(compressed,hash))
 gz,err:=gzip.NewReader(buffered);if err!=nil{return fail("gzip header")};defer gz.Close()
 gz.Multistream(false)
 expanded:=&io.LimitedReader{R:gz,N:runnerExpandedMax+1}
 tr:=tar.NewReader(expanded)
 m:=&RunnerTreeManifest{entries:make(map[string]runnerTreeEntry)}
 folded:=make(map[string]string);explicit:=make(map[string]bool)
 var links []string
 add:=func(name string,e runnerTreeEntry,actual bool)bool{
  fold:=strings.ToLower(name)
  if prior,ok:=folded[fold];ok && prior!=name{return false}
  if old,ok:=m.entries[name];ok{
   if !old.dir || !e.dir || (actual && explicit[name]){return false}
  }else{
   if len(m.entries)>=100000{return false}
   m.entries[name]=e;folded[fold]=name
  }
  if actual{explicit[name]=true}
  return true
 }
 for count:=0;;count++{
  h,err:=tr.Next();if err==io.EOF{break}
  if err!=nil || h==nil{return fail("tar header or truncated stream")}
  if count>=100000{return fail("entry limit")}
  dir:=h.Typeflag==tar.TypeDir
  symlink:=h.Typeflag==tar.TypeSymlink
  if !dir && !symlink && h.Typeflag!=tar.TypeReg && h.Typeflag!=tar.TypeRegA{return entryFail(count,h,"unsupported entry type")}
  if h.Mode&07000!=0 || h.Size<0 || h.Size>runnerExpandedMax || h.Mode&0400==0 ||
   (dir && (h.Size!=0 || h.Mode&0100==0)) || (symlink && h.Size!=0){return entryFail(count,h,"unsupported entry metadata")}
  for k:=range h.PAXRecords{if strings.HasPrefix(k,"GNU.sparse"){return entryFail(count,h,"sparse entry")}}
  name,ok:=manifestName(h.Name,dir);if !ok{return entryFail(count,h,"unsafe or unsupported path")}
  if name==""{if !dir || explicit[""]{return entryFail(count,h,"duplicate root")};explicit[""]=true;continue}
  for parent:=path.Dir(name);parent!=".";parent=path.Dir(parent){
   if !add(parent,runnerTreeEntry{dir:true},false){return entryFail(count,h,"parent path conflict or entry limit")}
  }
  e:=runnerTreeEntry{dir:dir,size:h.Size,executable:h.Mode&0100!=0}
  if symlink{
   if !validRunnerLinkText(h.Linkname){return entryFail(count,h,"unsafe symbolic link text")}
   e.link=h.Linkname;links=append(links,name)
  }else if !dir{
   sum:=sha256.New();n,err:=io.Copy(sum,tr)
   if err!=nil || n!=h.Size{return entryFail(count,h,"entry body incomplete")}
   e.digest=hex.EncodeToString(sum.Sum(nil))
  }
  if !add(name,e,true){return entryFail(count,h,"duplicate path, case collision or entry limit")}
 }
 listener:=m.entries[listenerArchivePath]
 if listener.dir || !listener.executable || listener.size<=0 || listener.size>listenerArchiveMax || listener.digest==""{return fail("missing or invalid Listener")}
 var padding [32768]byte
 for{
  n,err:=expanded.Read(padding[:])
  for _,b:=range padding[:n]{if b!=0{return fail("nonzero tar padding")}}
  if err==io.EOF{break}
  if err!=nil || n==0{return fail("gzip trailer or expanded stream")}
 }
 if expanded.N<=0{return fail("expanded size limit")}
 if _,err:=buffered.ReadByte();err!=io.EOF{return fail("trailing compressed bytes")}
 if compressed.N!=1 || hex.EncodeToString(hash.Sum(nil))!=p.SHA256{return fail("compressed pin mismatch")}
 if !m.validateLinks(links){return fail("symbolic link target missing, escaping, ambiguous or cyclic")}
 return m,nil
}
