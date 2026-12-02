package poc

import (
 "archive/tar"
 "bufio"
 "compress/gzip"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "io"
 "path"
 "strings"
)

// Immutable in-memory manifest derived from the pinned compressed stream.
// Only ordinary files and directories are supported in this first check.
// Links/special files and ambiguous case/path aliases fail closed.
type RunnerTreeManifest struct{
 entries map[string]runnerTreeEntry
}
type runnerTreeEntry struct{
 dir bool
 size int64
 digest string
 executable bool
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
 deny:=errors.New("pinned runner manifest not verified")
 pin,err:=hex.DecodeString(p.SHA256)
 if r==nil || err!=nil || len(pin)!=sha256.Size || p.Size<=0 || p.Size>1<<30{return nil,deny}
 compressed:=&io.LimitedReader{R:r,N:p.Size+1}
 hash:=sha256.New()
 buffered:=bufio.NewReader(io.TeeReader(compressed,hash))
 gz,err:=gzip.NewReader(buffered);if err!=nil{return nil,deny};defer gz.Close()
 gz.Multistream(false)
 expanded:=&io.LimitedReader{R:gz,N:runnerExpandedMax+1}
 tr:=tar.NewReader(expanded)
 m:=&RunnerTreeManifest{entries:make(map[string]runnerTreeEntry)}
 folded:=make(map[string]string);explicit:=make(map[string]bool)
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
  if err!=nil || h==nil || count>=100000{return nil,deny}
  dir:=h.Typeflag==tar.TypeDir
  if !dir && h.Typeflag!=tar.TypeReg && h.Typeflag!=tar.TypeRegA{return nil,deny}
  if h.Mode&07000!=0 || h.Size<0 || h.Size>runnerExpandedMax || h.Mode&0400==0 ||
   (dir && (h.Size!=0 || h.Mode&0100==0)){return nil,deny}
  for k:=range h.PAXRecords{if strings.HasPrefix(k,"GNU.sparse"){return nil,deny}}
  name,ok:=manifestName(h.Name,dir);if !ok{return nil,deny}
  if name==""{if !dir || explicit[""]{return nil,deny};explicit[""]=true;continue}
  for parent:=path.Dir(name);parent!=".";parent=path.Dir(parent){
   if !add(parent,runnerTreeEntry{dir:true},false){return nil,deny}
  }
  e:=runnerTreeEntry{dir:dir,size:h.Size,executable:h.Mode&0100!=0}
  if !dir{
   sum:=sha256.New();n,err:=io.Copy(sum,tr)
   if err!=nil || n!=h.Size{return nil,deny}
   e.digest=hex.EncodeToString(sum.Sum(nil))
  }
  if !add(name,e,true){return nil,deny}
 }
 listener:=m.entries[listenerArchivePath]
 if listener.dir || !listener.executable || listener.size<=0 || listener.size>listenerArchiveMax || listener.digest==""{return nil,deny}
 var padding [32768]byte
 for{
  n,err:=expanded.Read(padding[:])
  for _,b:=range padding[:n]{if b!=0{return nil,deny}}
  if err==io.EOF{break}
  if err!=nil || n==0{return nil,deny}
 }
 if expanded.N<=0{return nil,deny}
 if _,err:=buffered.ReadByte();err!=io.EOF{return nil,deny}
 if compressed.N!=1 || hex.EncodeToString(hash.Sum(nil))!=p.SHA256{return nil,deny}
 return m,nil
}
