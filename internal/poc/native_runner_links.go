package poc

import (
 "path"
 "strings"
)

// Relative printable ASCII, no empty components or absolute paths.
// Dot/dot-dot are resolved against known manifest directories, never
// cleaned blindly across a symbolic link or a non-directory.
func validRunnerLinkText(s string)bool{
 if s=="" || len(s)>1024 || strings.HasPrefix(s,"/"){return false}
 for _,c:=range s{if c<32 || c>126 || c=='\\' || c==':'{return false}}
 for _,part:=range strings.Split(s,"/"){if part==""{return false}}
 return true
}

// Resolve using only the pinned manifest, with no host filesystem access.
// Bounded expansions, no root escape, missing entries or case aliases.
// Relative symlink chains are permitted only if every step resolves.
func(m *RunnerTreeManifest)resolveLink(name string)(string,bool){
 e,ok:=m.entries[name]
 if !ok || !validRunnerLinkText(e.link){return "",false}
 var stack []string
 if parent:=path.Dir(name);parent!="."{stack=strings.Split(parent,"/")}
 pending:=strings.Split(e.link,"/")
 followed:=map[string]bool{name:true}
 for step:=0;len(pending)>0;step++{
  if step>=4096 || len(pending)>4096{return "",false}
  part:=pending[0];pending=pending[1:]
  switch part{
  case ".":continue
  case "..":
   if len(stack)==0{return "",false}
   stack=stack[:len(stack)-1];continue
  }
  full:=part
  if len(stack)>0{full=strings.Join(stack,"/")+"/"+part}
  item,ok:=m.entries[full]
  if !ok{return "",false}
  if item.link!=""{
   if len(followed)>=40 || followed[full] || !validRunnerLinkText(item.link){return "",false}
   followed[full]=true
   pending=append(strings.Split(item.link,"/"),pending...)
   continue
  }
  if len(pending)>0 && !item.dir{return "",false}
  stack=append(stack,part)
 }
 // Root directory aliases are deliberately not supported.
 if len(stack)==0{return "",false}
 target:=strings.Join(stack,"/")
 item,ok:=m.entries[target]
 return target,ok && item.link==""
}

// Physical directory edges plus resolved alias edges must be acyclic.
// This also rejects directory aliases that create recursive traversals,
// including cycles across sibling directories. Iterative topological
// traversal bounds stack use and does not inspect extracted paths.
func(m *RunnerTreeManifest)validateLinks(links []string)bool{
 edges:=make(map[string][]string)
 indegree:=make(map[string]int,len(m.entries)+1)
 indegree[""]=0
 for name:=range m.entries{indegree[name]=0}
 for name:=range m.entries{
  parent:=path.Dir(name);if parent=="."{parent=""}
  edges[parent]=append(edges[parent],name);indegree[name]++
 }
 for _,name:=range links{
  target,ok:=m.resolveLink(name);if !ok{return false}
  edges[name]=append(edges[name],target);indegree[target]++
 }
 queue:=[]string{}
 for name,n:=range indegree{if n==0{queue=append(queue,name)}}
 visited:=0
 for i:=0;i<len(queue);i++{
  visited++
  for _,next:=range edges[queue[i]]{
   indegree[next]--;if indegree[next]==0{queue=append(queue,next)}
  }
 }
 return visited==len(indegree)
}
