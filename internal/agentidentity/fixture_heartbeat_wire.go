package agentidentity

import (
 "crypto/rand"
 "crypto/tls"
 "encoding/binary"
 "io"
 "time"
)

// Fixed-size test-only wire protocol: one challenge, one heartbeat and
// one acknowledgement per connection. No remote listener or execution API.
// The challenge binds a frame to this connection, while the tracker
// retains the sequence high-water mark across connections.
const fixtureWireTimeout=3*time.Second
const heartbeatFrameSize=25

func writeFixtureFrame(w io.Writer,frame []byte)error{
 n,err:=w.Write(frame)
 if err!=nil||n!=len(frame){return errHeartbeat}
 return nil
}

// serveFixtureHeartbeat owns the connection and closes it on every
// outcome. A committed heartbeat may survive a lost acknowledgement.
func serveFixtureHeartbeat(h *fixtureHeartbeats,c *tls.Conn)error{
 if c==nil{return errHeartbeat}
 defer c.Close()
 if h==nil||c.SetDeadline(time.Now().Add(fixtureWireTimeout))!=nil{return errHeartbeat}
 if c.Handshake()!=nil{return errHeartbeat}
 if _,err:=authorizeFixtureConnection(h.registry,c);err!=nil{return errHeartbeat}
 var challenge [17]byte
 challenge[0]=1
 if _,err:=rand.Read(challenge[1:]);err!=nil{return errHeartbeat}
 if err:=writeFixtureFrame(c,challenge[:]);err!=nil{return err}
 var frame [heartbeatFrameSize]byte
 if _,err:=io.ReadFull(c,frame[:]);err!=nil{return errHeartbeat}
 if frame[0]!=2||string(frame[1:17])!=string(challenge[1:]){return errHeartbeat}
 seq:=binary.BigEndian.Uint64(frame[17:])
 if err:=h.receive(c,seq);err!=nil{return err}
 frame[0]=3
 return writeFixtureFrame(c,frame[:])
}

// sendFixtureHeartbeat owns an already configured pinned mTLS client.
// No retry or sequence reset is performed on ambiguous acknowledgement.
func sendFixtureHeartbeat(c *tls.Conn,seq uint64)error{
 if c==nil{return errHeartbeat}
 defer c.Close()
 if seq==0||c.SetDeadline(time.Now().Add(fixtureWireTimeout))!=nil{return errHeartbeat}
 if c.Handshake()!=nil{return errHeartbeat}
 var challenge [17]byte
 if _,err:=io.ReadFull(c,challenge[:]);err!=nil||challenge[0]!=1{return errHeartbeat}
 var frame [heartbeatFrameSize]byte
 frame[0]=2;copy(frame[1:17],challenge[1:])
 binary.BigEndian.PutUint64(frame[17:],seq)
 if err:=writeFixtureFrame(c,frame[:]);err!=nil{return err}
 var ack [heartbeatFrameSize]byte
 frame[0]=3
 if _,err:=io.ReadFull(c,ack[:]);err!=nil||ack!=frame{return errHeartbeat}
 return nil
}
