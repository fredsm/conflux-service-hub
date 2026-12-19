//go:build !linux

package workeripc

import (
	"context"
	"net"
)

func Serve(context.Context, string, *Broker) error                       { return ErrUnsupported }
func ServeReady(context.Context, string, *Broker, chan<- struct{}) error { return ErrUnsupported }
func dialPeer(context.Context, string, Peer) (net.Conn, error)           { return nil, ErrUnsupported }
func socketPeer(*net.UnixConn) (Peer, error)                             { return Peer{}, ErrUnsupported }
