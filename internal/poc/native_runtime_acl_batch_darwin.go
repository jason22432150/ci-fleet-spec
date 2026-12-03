//go:build darwin

package poc

import (
 "bytes"
 "context"
 "errors"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "sort"
 "strings"
 "time"
)

const nativeACLBatchSize=64
const nativeACLBatchOutputLimit=128<<10
const nativeACLBatchPathLimit=2048

// Only canonical printable ASCII absolute paths are supported, matching
// the pinned manifest's name policy. Never pass switches or shell text.
func nativeACLBatchPathValid(p string)bool{
 if !filepath.IsAbs(p) || filepath.Clean(p)!=p || len(p)>nativeACLBatchPathLimit{return false}
 for _,b:=range []byte(p){if b<32 || b>126{return false}}
 return true
}

// Numeric uid/gid and long directory-as-entry listing. Every record must
// be a single regular-file/directory header with no ACL marker or ACE.
// Paths are matched exactly, including spaces, independent of sort order.
// An extended-attribute marker may coexist with ACLs; any ACE line still
// fails the exact one-header-per-path contract.
func nativeEmptyACLBatchMatches(raw string,paths []string)bool{
 if len(paths)==0 || len(paths)>nativeACLBatchSize || len(raw)>nativeACLBatchOutputLimit || !strings.HasSuffix(raw,"\n"){return false}
 expected:=make(map[string]bool,len(paths))
 for _,p:=range paths{
  if !nativeACLBatchPathValid(p) || expected[p]{return false}
  expected[p]=true
 }
 lines:=strings.Split(strings.TrimSuffix(raw,"\n"),"\n")
 if len(lines)!=len(paths){return false}
 for _,line:=range lines{
  if len(line)<12 || (line[0]!='-' && line[0]!='d') || (line[10]!=' ' && line[10]!='@'){return false}
  for i:=1;i<10;i++{
   if !strings.ContainsRune("rwxstST-",rune(line[i])){return false}
  }
  split:=strings.Index(line," /")
  if split<11{return false}
  p:=line[split+1:]
  if !expected[p]{return false}
  delete(expected,p)
 }
 return len(expected)==0
}

type nativeACLBatchBuffer struct{data bytes.Buffer}
func(b *nativeACLBatchBuffer)Write(p []byte)(int,error){
 if len(p)>nativeACLBatchOutputLimit-b.data.Len(){return 0,errors.New("ACL batch observation exceeds limit")}
 return b.data.Write(p)
}

// Check each path before invoking ls; -d avoids traversing directories.
// No symlink input, no recursive listing, no shell, no unbounded output.
// Caller verifies the whole protected tree before and after this scan.
func inspectNativeEmptyACLBatch(ctx context.Context,paths []string)bool{
 if ctx.Err()!=nil || len(paths)==0 || len(paths)>nativeACLBatchSize{return false}
 seen:=map[string]bool{}
 for _,p:=range paths{
  if !nativeACLBatchPathValid(p) || seen[p]{return false}
  seen[p]=true
  info,err:=os.Lstat(p)
  if err!=nil || (!info.IsDir() && !info.Mode().IsRegular()){return false}
 }
 bounded,cancel:=context.WithTimeout(ctx,5*time.Second);defer cancel()
 args:=append([]string{"-lden"},paths...)
 cmd:=exec.CommandContext(bounded,"/bin/ls",args...)
 cmd.Env=[]string{"PATH=/usr/bin:/bin","LC_ALL=C"};cmd.Dir="/"
 var b nativeACLBatchBuffer
 cmd.Stdout=&b;cmd.Stderr=io.Discard
 return cmd.Run()==nil && nativeEmptyACLBatchMatches(b.data.String(),paths) && ctx.Err()==nil
}

// Exact manifest inventory only. Symbolic links remain checked by the
// tree verifier, never passed to ls. Named ACLs retain single-entry checks.
func inspectNativePayloadEmptyACL(ctx context.Context,m *RunnerTreeManifest,root string)bool{
 if m==nil || m.EntryCount()==0 || !nativeACLBatchPathValid(root){return false}
 paths:=make([]string,0,m.EntryCount())
 for name,e:=range m.entries{
  if e.link==""{paths=append(paths,filepath.Join(root,filepath.FromSlash(name)))}
 }
 if len(paths)==0{return false}
 sort.Strings(paths)
 for i:=0;i<len(paths);i+=nativeACLBatchSize{
  end:=i+nativeACLBatchSize;if end>len(paths){end=len(paths)}
  if !inspectNativeEmptyACLBatch(ctx,paths[i:end]){return false}
 }
 return ctx.Err()==nil
}
