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
