package sftpflux

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"
)

const maxPacket=256<<10

// packetGate permits exactly one complete request before its complete
// response. It does not interpret SFTP payloads; the patched library owns
// protocol parsing. This bounds queued data and serializes writes by offset.
type packetGate struct{
	ctx context.Context
	ch io.ReadWriteCloser
	raw net.Conn
	idle time.Duration
	end time.Time
	ready chan struct{}
	done chan struct{}
	once sync.Once
	in []byte
	out int
}
func newPacketGate(ctx context.Context,ch io.ReadWriteCloser,raw net.Conn,idle time.Duration,end time.Time)*packetGate{
	g:=&packetGate{ctx:ctx,ch:ch,raw:raw,idle:idle,end:end,ready:make(chan struct{},1),done:make(chan struct{})};g.ready<-struct{}{};return g
}
func(g *packetGate) Read(p []byte)(int,error){
	if len(p)==0{return 0,nil}
	if len(g.in)==0{
		select{case <-g.ctx.Done():return 0,g.ctx.Err();case <-g.done:return 0,io.EOF;case <-g.ready:}
		_ = g.raw.SetReadDeadline(minTime(g.end,time.Now().Add(g.idle)))
		var hdr [4]byte
		if _,e:=io.ReadFull(g.ch,hdr[:]);e!=nil{return 0,e}
		n:=binary.BigEndian.Uint32(hdr[:]);if n<1||n>maxPacket{return 0,io.ErrUnexpectedEOF}
		g.in=make([]byte,4+int(n));copy(g.in,hdr[:])
		if _,e:=io.ReadFull(g.ch,g.in[4:]);e!=nil{return 0,e}
		// No network read is required during the storage operation.
		_ = g.raw.SetReadDeadline(g.end)
	}
	n:=copy(p,g.in);g.in=g.in[n:];return n,nil
}
func(g *packetGate) Write(p []byte)(int,error){
	if g.out==0{
		if len(p)<4{_ = g.Close();return 0,io.ErrShortWrite}
		n:=binary.BigEndian.Uint32(p[:4]);if n<1||n>maxPacket{_ = g.Close();return 0,io.ErrShortWrite};g.out=int(n)+4
	}
	if len(p)>g.out{_ = g.Close();return 0,io.ErrShortWrite}
	_ = g.raw.SetWriteDeadline(minTime(g.end,time.Now().Add(g.idle)))
	n,e:=g.ch.Write(p);g.out-=n
	if e==nil&&n!=len(p){e=io.ErrShortWrite}
	if e!=nil{_ = g.Close();return n,e}
	if g.out==0{
		select{case g.ready<-struct{}{}:case <-g.done:case <-g.ctx.Done():}
	}
	return n,nil
}
func(g *packetGate) Close()error{
	g.once.Do(func(){close(g.done);_ = g.raw.Close()})
	return nil
}
