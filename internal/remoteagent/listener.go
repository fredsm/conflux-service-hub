package remoteagent

import (
	"net"
	"sync"
)

// Bound concurrent accepted sockets, including clients that never complete TLS.
type limitedListener struct {
	net.Listener
	slots chan struct{}
}
type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error { e := c.Conn.Close(); c.once.Do(c.release); return e }
func LimitListener(l net.Listener, n int) net.Listener {
	if n < 1 {
		n = 1
	}
	return &limitedListener{Listener: l, slots: make(chan struct{}, n)}
}
func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, e := l.Listener.Accept()
		if e != nil {
			return nil, e
		}
		select {
		case l.slots <- struct{}{}:
			return &limitedConn{Conn: c, release: func() { <-l.slots }}, nil
		default:
			_ = c.Close()
		}
	}
}
