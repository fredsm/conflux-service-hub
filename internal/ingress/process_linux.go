//go:build linux

package ingress

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func Supported() bool {
	if os.Geteuid() == 0 || os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return false
	}
	_, e := os.Stat("/proc/self/exe")
	return e == nil
}

type processListener struct {
	conn          *net.UnixConn
	life          *os.File
	cmd           *exec.Cmd
	address       netip.AddrPort
	peer          syscall.Ucred
	acceptMu      sync.Mutex
	stopOnce      sync.Once
	stopped, done chan struct{}
}

func listen(ctx context.Context, network string, address netip.AddrPort) (OwnerListener, error) {
	if !Supported() {
		return nil, ErrDenied
	}
	parent, child, e := socketPair()
	if e != nil {
		return nil, e
	}
	defer parent.Close()
	defer child.Close()
	lifeRead, lifeWrite, e := os.Pipe()
	if e != nil {
		return nil, ErrUnavailable
	}
	defer lifeRead.Close()
	conn, e := unixConn(parent)
	if e != nil {
		_ = lifeWrite.Close()
		return nil, e
	}
	_ = parent.Close()
	cmd := exec.Command("/proc/self/exe", ChildArgument)
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.ExtraFiles = []*os.File{child, lifeRead}
	if e = cmd.Start(); e != nil {
		_ = conn.Close()
		_ = lifeWrite.Close()
		return nil, ErrUnavailable
	}
	_ = child.Close()
	_ = lifeRead.Close()
	l := &processListener{conn: conn, life: lifeWrite, cmd: cmd, address: address, peer: credentials(cmd.Process.Pid), stopped: make(chan struct{}), done: make(chan struct{})}
	go func() { _ = cmd.Wait(); l.stop(); close(l.done) }()
	startup, cancel := context.WithTimeout(ctx, BootstrapTimeout)
	defer cancel()
	stop := context.AfterFunc(startup, l.stop)
	defer stop()
	deadline, _ := startup.Deadline()
	if conn.SetDeadline(deadline) != nil || send(conn, bootstrap, network+"\n"+address.String(), -1) != nil {
		_ = l.Close()
		return nil, ErrUnavailable
	}
	p, e := receive(conn, l.peer)
	if e != nil {
		_ = l.Close()
		return nil, ErrUnavailable
	}
	p.close()
	if p.kind != ready || p.fd >= 0 || p.payload != address.String() {
		_ = l.Close()
		return nil, ErrUnavailable
	}
	if !stop() || startup.Err() != nil || conn.SetDeadline(time.Time{}) != nil {
		_ = l.Close()
		return nil, ErrUnavailable
	}
	return l, nil
}
func (l *processListener) PID() int              { return l.cmd.Process.Pid }
func (l *processListener) Done() <-chan struct{} { return l.done }
func (l *processListener) Addr() net.Addr        { return net.TCPAddrFromAddrPort(l.address) }
func (l *processListener) stop() {
	l.stopOnce.Do(func() {
		close(l.stopped)
		_ = l.conn.Close()
		_ = l.life.Close()
		go func() {
			timer := time.NewTimer(ShutdownGrace)
			defer timer.Stop()
			select {
			case <-l.done:
				return
			case <-timer.C:
				_ = l.cmd.Process.Kill()
			}
		}()
	})
}
func (l *processListener) Close() error { l.stop(); return nil }
func (l *processListener) Wait(ctx context.Context) error {
	select {
	case <-l.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (l *processListener) Accept() (net.Conn, error) {
	l.acceptMu.Lock()
	defer l.acceptMu.Unlock()
	for {
		select {
		case <-l.stopped:
			return nil, net.ErrClosed
		default:
		}
		// One accept credit at a time, only after Core's connection slot was
		// acquired. Idle replies also detect a wedged acceptor within 3 seconds.
		if l.conn.SetDeadline(time.Now().Add(ExchangeTimeout)) != nil || send(l.conn, accept, "", -1) != nil {
			l.stop()
			return nil, ErrUnavailable
		}
		p, e := receive(l.conn, l.peer)
		if e != nil {
			l.stop()
			return nil, ErrUnavailable
		}
		if p.kind == idle && p.fd < 0 && p.payload == "" {
			continue
		}
		if p.kind != accepted || p.fd < 0 || p.payload != "" {
			p.close()
			l.stop()
			return nil, ErrProtocol
		}
		conn, e := acceptedConn(p.fd, l.address)
		if e != nil {
			l.stop()
			return nil, e
		}
		select {
		case <-l.stopped:
			_ = conn.Close()
			return nil, net.ErrClosed
		default:
			return conn, nil
		}
	}
}

// Validate the passed fd is an actual connected TCP socket of the bound
// address/family/port, not a listener, file, Unix socket or other resource.
func acceptedConn(fd int, address netip.AddrPort) (net.Conn, error) {
	f := os.NewFile(uintptr(fd), "ingress-accepted")
	if f == nil {
		_ = syscall.Close(fd)
		return nil, ErrProtocol
	}
	defer f.Close()
	typ, e := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
	if e != nil || typ != syscall.SOCK_STREAM {
		return nil, ErrProtocol
	}
	listening, e := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN)
	if e != nil || listening != 0 {
		return nil, ErrProtocol
	}
	n, e := net.FileConn(f)
	if e != nil {
		return nil, ErrProtocol
	}
	tcp, ok := n.(*net.TCPConn)
	if !ok {
		_ = n.Close()
		return nil, ErrProtocol
	}
	local, ok := tcp.LocalAddr().(*net.TCPAddr)
	remote, rok := tcp.RemoteAddr().(*net.TCPAddr)
	if !ok || !rok {
		_ = tcp.Close()
		return nil, ErrProtocol
	}
	a := local.AddrPort()
	r := remote.AddrPort()
	ip := a.Addr().Unmap()
	if !a.IsValid() || !r.IsValid() || r.Port() == 0 || a.Port() != address.Port() || ip.Is4() != address.Addr().Is4() || (!address.Addr().IsUnspecified() && ip != address.Addr()) {
		_ = tcp.Close()
		return nil, ErrProtocol
	}
	return tcp, nil
}
func inheritedPipe(fd int) (*os.File, error) {
	var st syscall.Stat_t
	target, e := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	if e != nil || !strings.HasPrefix(target, "pipe:[") || !strings.HasSuffix(target, "]") || syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFIFO {
		return nil, ErrDenied
	}
	if syscall.SetNonblock(fd, true) != nil {
		return nil, ErrDenied
	}
	syscall.CloseOnExec(fd)
	f := os.NewFile(uintptr(fd), "ingress-lifetime")
	if f == nil {
		return nil, ErrDenied
	}
	return f, nil
}

// RunChild executes before any Core config, TLS, DB, Vault, or HTTP setup.
func RunChild() error {
	if !Supported() {
		return ErrDenied
	}
	parent := credentials(os.Getppid())
	if parent.Pid <= 1 {
		return ErrDenied
	}
	typ, e := syscall.GetsockoptInt(3, syscall.SOL_SOCKET, syscall.SO_TYPE)
	if e != nil || typ != syscall.SOCK_SEQPACKET {
		return ErrDenied
	}
	if syscall.SetsockoptInt(3, syscall.SOL_SOCKET, syscall.SO_PASSCRED, 1) != nil {
		return ErrDenied
	}
	syscall.CloseOnExec(3)
	f := os.NewFile(3, "ingress-channel")
	if f == nil {
		return ErrDenied
	}
	conn, e := unixConn(f)
	_ = f.Close()
	if e != nil {
		return e
	}
	defer conn.Close()
	life, e := inheritedPipe(4)
	if e != nil {
		return e
	}
	defer life.Close()
	// Closing the lifetime pipe (including parent death) closes the channel
	// and cancels a pending TCP accept, independent of client traffic.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { var b [1]byte; _, _ = life.Read(b[:]); cancel(); _ = conn.Close() }()
	if conn.SetDeadline(time.Now().Add(BootstrapTimeout)) != nil {
		return ErrUnavailable
	}
	p, e := receive(conn, parent)
	if e != nil {
		return e
	}
	p.close()
	network, address, ok := strings.Cut(p.payload, "\n")
	if p.kind != bootstrap || p.fd >= 0 || !ok {
		return ErrProtocol
	}
	addr, e := validateAddress(network, address)
	if e != nil {
		return e
	}
	start, stop := context.WithTimeout(ctx, BootstrapTimeout)
	raw, e := (&net.ListenConfig{}).Listen(start, network, addr.String())
	stop()
	if e != nil {
		_ = send(conn, refused, "", -1)
		return ErrUnavailable
	}
	listener, ok := raw.(*net.TCPListener)
	if !ok {
		_ = raw.Close()
		return ErrProtocol
	}
	defer listener.Close()
	closeListener := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer closeListener()
	if send(conn, ready, listener.Addr().String(), -1) != nil || conn.SetDeadline(time.Time{}) != nil {
		return ErrUnavailable
	}
	for {
		p, e = receive(conn, parent)
		if e != nil {
			if ctx.Err() != nil || errors.Is(e, io.EOF) || errors.Is(e, net.ErrClosed) {
				return nil
			}
			return e
		}
		p.close()
		if p.kind != accept || p.fd >= 0 || p.payload != "" {
			return ErrProtocol
		}
		if listener.SetDeadline(time.Now().Add(AcceptLease)) != nil {
			return ErrUnavailable
		}
		tcp, e := listener.AcceptTCP()
		if e != nil {
			if ctx.Err() != nil {
				return nil
			}
			if ne, ok := e.(net.Error); ok && ne.Timeout() {
				if send(conn, idle, "", -1) != nil {
					return ErrUnavailable
				}
				continue
			}
			_ = send(conn, refused, "", -1)
			return ErrUnavailable
		}
		acceptedFile, e := tcp.File()
		_ = tcp.Close()
		if e != nil {
			return ErrUnavailable
		}
		e = send(conn, accepted, "", int(acceptedFile.Fd()))
		_ = acceptedFile.Close()
		if e != nil {
			return ErrUnavailable
		}
	}
}
