//go:build linux

package ingress

import (
	"net"
	"os"
	"syscall"
)

const maxPacket = 256
const (
	bootstrap byte = 1
	ready     byte = 2
	accept    byte = 3
	accepted  byte = 4
	idle      byte = 5
	refused   byte = 6
)

type packet struct {
	kind    byte
	payload string
	fd      int
}

func (p packet) close() {
	if p.fd >= 0 {
		_ = syscall.Close(p.fd)
	}
}
func credentials(pid int) syscall.Ucred {
	return syscall.Ucred{Pid: int32(pid), Uid: uint32(os.Geteuid()), Gid: uint32(os.Getegid())}
}
func socketPair() (*os.File, *os.File, error) {
	fds, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if e != nil {
		return nil, nil, ErrUnavailable
	}
	for _, fd := range fds {
		if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_PASSCRED, 1) != nil {
			_ = syscall.Close(fds[0])
			_ = syscall.Close(fds[1])
			return nil, nil, ErrUnavailable
		}
	}
	return os.NewFile(uintptr(fds[0]), "ingress-core"), os.NewFile(uintptr(fds[1]), "ingress-child"), nil
}
func unixConn(f *os.File) (*net.UnixConn, error) {
	n, e := net.FileConn(f)
	if e != nil {
		return nil, ErrDenied
	}
	c, ok := n.(*net.UnixConn)
	if !ok {
		_ = n.Close()
		return nil, ErrDenied
	}
	return c, nil
}
func send(c *net.UnixConn, kind byte, payload string, fd int) error {
	if len(payload)+1 > maxPacket {
		return ErrProtocol
	}
	data := append([]byte{kind}, payload...)
	var oob []byte
	if fd >= 0 {
		oob = syscall.UnixRights(fd)
	}
	n, on, e := c.WriteMsgUnix(data, oob, nil)
	if e != nil {
		return e
	}
	if n != len(data) || on != len(oob) {
		return ErrProtocol
	}
	return nil
}

// SO_PASSCRED authenticates each datagram using kernel-generated credentials.
// Every received descriptor is closed on any validation failure.
func receive(c *net.UnixConn, expected syscall.Ucred) (packet, error) {
	var data [maxPacket]byte
	oob := make([]byte, syscall.CmsgSpace(syscall.SizeofUcred)+syscall.CmsgSpace(16))
	n, on, flags, _, e := c.ReadMsgUnix(data[:], oob)
	msgs, parseErr := syscall.ParseSocketControlMessage(oob[:on])
	valid := parseErr == nil && e == nil && n > 0 && flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) == 0
	fds := []int{}
	creds := 0
	for _, msg := range msgs {
		if msg.Header.Level != syscall.SOL_SOCKET {
			valid = false
			continue
		}
		switch msg.Header.Type {
		case syscall.SCM_RIGHTS:
			rights, err := syscall.ParseUnixRights(&msg)
			if err != nil {
				valid = false
				continue
			}
			for _, fd := range rights {
				syscall.CloseOnExec(fd)
				fds = append(fds, fd)
			}
		case syscall.SCM_CREDENTIALS:
			cred, err := syscall.ParseUnixCredentials(&msg)
			creds++
			if err != nil || cred == nil || *cred != expected {
				valid = false
			}
		default:
			valid = false
		}
	}
	if !valid || creds != 1 || len(fds) > 1 {
		for _, fd := range fds {
			_ = syscall.Close(fd)
		}
		if e != nil {
			return packet{fd: -1}, e
		}
		return packet{fd: -1}, ErrProtocol
	}
	p := packet{kind: data[0], payload: string(data[1:n]), fd: -1}
	if len(fds) == 1 {
		p.fd = fds[0]
	}
	return p, nil
}
