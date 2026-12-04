package management

import (
 "context"
 "crypto/rand"
 "encoding/hex"
 "errors"
 "io"
 "log"
 "net"
 "net/http"
 "sync"
 "time"
)

var ErrOfflineTransport=errors.New("offline management transport unavailable")

const (
 offlineMaxConnections=16
 offlineMaxHeaderBytes=8<<10
 offlineShutdownLimit=2*time.Second
)

// A bounded listener reserves a slot before accepting a connection.
// The OS backlog is separate; at most limit accepted connections are
// handed to net/http. Closing the listener also wakes a blocked Accept.
type boundedListener struct {
 net.Listener
 slots chan struct{}
 closed chan struct{}
 once sync.Once
}

func newBoundedListener(l net.Listener,limit int)*boundedListener{
 return &boundedListener{Listener:l,slots:make(chan struct{},limit),closed:make(chan struct{})}
}

func(l *boundedListener)Accept()(net.Conn,error){
 select{
 case <-l.closed:return nil,net.ErrClosed
 case l.slots<-struct{}{}:
 }
 c,err:=l.Listener.Accept()
 if err!=nil{<-l.slots;return nil,err}
 return &boundedConn{Conn:c,release:func(){<-l.slots}},nil
}

func(l *boundedListener)Close()error{
 var err error
 l.once.Do(func(){close(l.closed);err=l.Listener.Close()})
 return err
}

type boundedConn struct{
 net.Conn
 once sync.Once
 release func()
}

func(c *boundedConn)Close()error{
 err:=c.Conn.Close()
 c.once.Do(c.release)
 return err
}

// OfflineServer owns a disposable IPv4 loopback socket with immutable
// historical status. It is not a Controller, persistent service or
// user-authenticated IPC boundary. Never copy it after initialization.
type OfflineServer struct{
 authority string
 server *http.Server
 done chan struct{}
 serveErr error // written before done closes, read only after done
}

// StartOfflineServer uses an OS-selected port on literal 127.0.0.1.
// There is no caller-selectable address, proxy, file, DB or live provider.
// A fresh random token is returned once to the caller for in-memory
// client use; never put it in a URL, command argument, file or log.
// Cancellation closes the listener and active HTTP connections.
// The caller must also call Shutdown when done.
func StartOfflineServer(ctx context.Context,payload []byte,revision int64,generation string,now time.Time)(*OfflineServer,string,error){
 if ctx==nil||ctx.Err()!=nil{return nil,"",ErrOfflineTransport}
 var secret [32]byte
 if _,err:=rand.Read(secret[:]);err!=nil{return nil,"",ErrOfflineTransport}
 token:=hex.EncodeToString(secret[:])
 clear(secret[:])
 l,err:=(&net.ListenConfig{}).Listen(ctx,"tcp4","127.0.0.1:0")
 if err!=nil{return nil,"",ErrOfflineTransport}
 address:=l.Addr().String()
 api,err:=NewOfflineAPI(address,token,payload,revision,generation,now)
 if err!=nil||ctx.Err()!=nil{_ = l.Close();return nil,"",ErrOfflineTransport}
 bounded:=newBoundedListener(l,offlineMaxConnections)
 srv:=&http.Server{
  Addr:address,Handler:api,
  ReadHeaderTimeout:2*time.Second,ReadTimeout:3*time.Second,
  WriteTimeout:3*time.Second,IdleTimeout:2*time.Second,
  MaxHeaderBytes:offlineMaxHeaderBytes,
  ErrorLog:log.New(io.Discard,"",0),
 }
 srv.SetKeepAlivesEnabled(false)
 out:=&OfflineServer{authority:address,server:srv,done:make(chan struct{})}
 go func(){
  err:=srv.Serve(bounded)
  if !errors.Is(err,http.ErrServerClosed){
   out.serveErr=ErrOfflineTransport
   _=srv.Close()
  }
  close(out.done)
 }()
 go func(){
  select{
  case <-ctx.Done():_ = srv.Close()
  case <-out.done:
  }
 }()
 return out,token,nil
}

// Authority exposes only the literal address; no token or other secret.
func(s *OfflineServer)Authority()string{
 if s==nil{return ""}
 return s.authority
}

// Done closes when the accept/Serve loop exits, not as proof that an
// arbitrary in-flight operation completed. There are no job operations.
func(s *OfflineServer)Done()<-chan struct{}{
 if s==nil{return nil}
 return s.done
}

// Shutdown drains HTTP requests for at most two seconds (or the caller's
// earlier deadline). A failed drain forcibly closes HTTP connections.
// A canceled context still closes the server. Repeated calls are safe.
// This never starts or stops a CI job or any external process.
func(s *OfflineServer)Shutdown(ctx context.Context)error{
 if s==nil||s.server==nil||ctx==nil{return ErrOfflineTransport}
 bounded,cancel:=context.WithTimeout(ctx,offlineShutdownLimit)
 defer cancel()
 err:=s.server.Shutdown(bounded)
 if err!=nil{_ = s.server.Close()}
 <-s.done
 if err!=nil||s.serveErr!=nil{return ErrOfflineTransport}
 return nil
}
