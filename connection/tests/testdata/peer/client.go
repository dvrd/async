package main

import (
 "bufio"
 "crypto/tls"
 "crypto/x509"
 "flag"
 "fmt"
 "io"
 "net"
 "os"
 "sync"
 "time"
)

func must(e error) { if e != nil { panic(e) } }
func main() {
 endpoint:=flag.String("endpoint","","owned endpoint")
 root:=flag.String("root","","issuer root only")
 admission:=flag.Bool("admission-stdin",false,"test control acknowledgements; no TLS wire changes")
 count:=flag.Int("count",1,"bounded concurrent connections")
 flag.Parse()
 if *count<1 || *count>256 {panic("connection bound")}
 pem,e:=os.ReadFile(*root);must(e)
 roots:=x509.NewCertPool();if !roots.AppendCertsFromPEM(pem){panic("root PEM")}
 sockets:=make([]net.Conn,*count)
 control:=bufio.NewReader(os.Stdin)
 for i:=range sockets {
  sockets[i],e=net.DialTimeout("tcp",*endpoint,2*time.Second);must(e)
  if *admission {
   line,e:=control.ReadString('\n');must(e)
   var index int;n,e:=fmt.Sscanf(line,"ADMITTED %d",&index);must(e)
   if n!=1 || index!=i {panic("admission order")}
  }
 }
 ready:=make(chan struct{},*count);release:=make(chan struct{})
 var wait sync.WaitGroup
 for _,raw:=range sockets {
  wait.Add(1)
  go func(raw net.Conn){
   defer wait.Done()
   must(raw.SetDeadline(time.Now().Add(30*time.Second)))
   c:=tls.Client(raw,&tls.Config{RootCAs:roots,ServerName:"synthetic.invalid",MinVersion:tls.VersionTLS13,MaxVersion:tls.VersionTLS13,NextProtos:[]string{"http/1.1"},CurvePreferences:[]tls.CurveID{tls.X25519}})
   must(c.Handshake());if !c.ConnectionState().HandshakeComplete || c.ConnectionState().NegotiatedProtocol!="http/1.1"{panic("authentication/ALPN")}
   ready<-struct{}{};<-release
   payload:=make([]byte,40000);for i:=range payload {payload[i]=byte(i%251)}
   sent:=make(chan error,1)
   go func(){n,e:=c.Write(payload);if e==nil && n!=len(payload){e=io.ErrShortWrite};sent<-e}()
   got:=make([]byte,40000);_,e:=io.ReadFull(c,got);must(e)
   for i,b:=range got {if b!=byte(250-i%251){panic("response bytes")}}
   must(<-sent);must(c.Close())
  }(raw)
 }
 for i:=0;i<*count;i++{<-ready};close(release);wait.Wait()
 fmt.Printf("{\"authenticated\":%d,\"completed\":%d,\"issuer_root_only\":true}\n",*count,*count)
}
