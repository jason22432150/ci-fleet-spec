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

const listenerArchivePath = "bin/Runner.Listener"
const listenerArchiveMax int64 = 64<<20
const runnerExpandedMax int64 = 2<<30

// DerivePinnedMacX64ListenerDigest derives the expected Listener digest
// from the exact pinned official macOS x64 compressed package. The
// compressed bytes are hashed on the same stream as tar decoding; no
// separate verify/reopen race. Nothing is extracted or executed.
// The reader must be a finite local source owned by the controller.
func DerivePinnedMacX64ListenerDigest(r io.Reader)(string,error){
 p,err:=PinnedRunnerPackage("darwin","amd64")
 if err!=nil{return "",err}
 return deriveListenerArchiveDigest(r,p)
}

// The metadata override is private and used with tiny synthetic archives
// in tests. Production entry points always use the compiled-in pin.
func deriveListenerArchiveDigest(r io.Reader,p RunnerPackage)(string,error){
 deny:=errors.New("pinned runner listener archive not verified")
 pin,err:=hex.DecodeString(p.SHA256)
 if r==nil || err!=nil || len(pin)!=sha256.Size || p.Size<=0 || p.Size>1<<30{return "",deny}
 compressed:=&io.LimitedReader{R:r,N:p.Size+1}
 archiveHash:=sha256.New()
 buffered:=bufio.NewReader(io.TeeReader(compressed,archiveHash))
 gz,err:=gzip.NewReader(buffered)
 if err!=nil{return "",deny}
 defer gz.Close()
 gz.Multistream(false)
 expanded:=&io.LimitedReader{R:gz,N:runnerExpandedMax+1}
 tr:=tar.NewReader(expanded)
 listener:=""
 for entries:=0;;entries++{
  if entries>=100000{return "",deny}
  h,err:=tr.Next()
  if err==io.EOF{break}
  if err!=nil || h==nil{return "",deny}
  // Refuse aliases, duplicates, links and nonregular target entries.
  // Case-folding catches aliases on the usual macOS filesystem.
  if !strings.EqualFold(path.Clean(h.Name),listenerArchivePath){continue}
  if listener!="" || (h.Name!=listenerArchivePath && h.Name!="./"+listenerArchivePath) ||
   (h.Typeflag!=tar.TypeReg && h.Typeflag!=tar.TypeRegA) ||
   h.Size<=0 || h.Size>listenerArchiveMax || h.Mode&0100==0{return "",deny}
  hash:=sha256.New()
  n,err:=io.Copy(hash,tr)
  if err!=nil || n!=h.Size{return "",deny}
  listener=hex.EncodeToString(hash.Sum(nil))
 }
 if listener==""{return "",deny}
 // Drain zero tar padding through the gzip checksum/trailer. Reject a
 // second gzip member, extra compressed bytes or expanded-size overflow.
 var padding [32768]byte
 for {
  n,err:=expanded.Read(padding[:])
  for _,b:=range padding[:n]{if b!=0{return "",deny}}
  if err==io.EOF{break}
  if err!=nil || n==0{return "",deny}
 }
 if expanded.N<=0{return "",deny}
 if _,err:=buffered.ReadByte();err!=io.EOF{return "",deny}
 if compressed.N!=1 || hex.EncodeToString(archiveHash.Sum(nil))!=p.SHA256{return "",deny}
 return listener,nil
}
