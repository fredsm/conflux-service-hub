package runtime

import (
	"context"
	"net"
	"net/netip"
)

// NetworkLease is the exact running generation a future network dispatcher
// must validate independently of the listener's admission. Merely holding
// this data grants no access to transport, Vault or sockets.
type NetworkLease struct {
	FluxID             string
	Revision           uint64
	ListenerID         string
	ListenerGeneration string
}

type ForwardTarget struct { Host string; Port uint16 }
type forwardAdmissionKey struct{}
type ForwardAdmission struct{
 Lease NetworkLease
 Dial func(context.Context,ForwardTarget,string)(net.Conn,error)
 Check func(context.Context,ForwardTarget,string,netip.AddrPort)error
 Report func(int64,int64)
}
func WithForwardAdmission(ctx context.Context,a ForwardAdmission)context.Context{return context.WithValue(ctx,forwardAdmissionKey{},a)}
func AdmittedForward(ctx context.Context,lease NetworkLease)(ForwardAdmission,bool){
 a,ok:=ctx.Value(forwardAdmissionKey{}).(ForwardAdmission)
 return a,ok&&a.Lease==lease&&lease.Revision!=0&&a.Dial!=nil&&a.Check!=nil
}
type ForwardDispatcher interface{DispatchForward(context.Context,NetworkLease,net.Conn)error}

type streamAdmissionKey struct{}
type StreamAdmission struct{
 Lease NetworkLease
 Dial func(context.Context)(net.Conn,error)
 Check func(context.Context)error
 Report func(int64,int64)
}
func WithStreamAdmission(ctx context.Context,a StreamAdmission)context.Context{return context.WithValue(ctx,streamAdmissionKey{},a)}
func AdmittedStream(ctx context.Context,lease NetworkLease)(StreamAdmission,bool){
 a,ok:=ctx.Value(streamAdmissionKey{}).(StreamAdmission)
 return a,ok&&a.Lease==lease&&lease.Revision!=0&&a.Dial!=nil&&a.Check!=nil
}

type datagramAdmissionKey struct{}
type DatagramAdmission struct{
 Lease NetworkLease
 Source netip.AddrPort
 Dial func(context.Context)(net.Conn,error)
 Check func(context.Context)error
 Reply func([]byte)error
 Reserve func()(func(),bool)
 Report func(string,uint64)
}
func WithDatagramAdmission(ctx context.Context,a DatagramAdmission)context.Context{return context.WithValue(ctx,datagramAdmissionKey{},a)}
func AdmittedDatagram(ctx context.Context,lease NetworkLease,source netip.AddrPort)(DatagramAdmission,bool){
 a,ok:=ctx.Value(datagramAdmissionKey{}).(DatagramAdmission)
 return a,ok&&a.Lease==lease&&a.Source==source&&lease.Revision!=0&&a.Dial!=nil&&a.Check!=nil&&a.Reply!=nil&&a.Reserve!=nil&&a.Report!=nil
}

// StreamDispatcher and DatagramDispatcher define optional execution
// boundaries without changing ServiceExecutor or enabling any adapter.
// The stream caller owns the connection and cancels context on retirement.
// Datagram payloads are bounded and must not outlive the call.
type StreamDispatcher interface {
	DispatchStream(context.Context, NetworkLease, net.Conn) error
}
type DatagramDispatcher interface {
	DispatchDatagram(context.Context, NetworkLease, netip.AddrPort, []byte) error
}
