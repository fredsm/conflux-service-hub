package netbudget

import (
	"sync"
	"testing"
)

func TestSharedLimitsAndIdempotentRelease(t *testing.T) {
	p := New(Limits{Sessions: 3, StreamSessions: 2, DatagramSessions: 2, BufferBytes: 100, DestinationSetups: 1})
	a, ok := p.Reserve(Stream, 40)
	if !ok {
		t.Fatal("stream")
	}
	b, ok := p.Reserve(Datagram, 50)
	if !ok {
		t.Fatal("datagram")
	}
	if _, ok = p.Reserve(Stream, 11); ok {
		t.Fatal("shared memory exceeded")
	}
	d, ok := p.Reserve(Stream, 10)
	if !ok {
		t.Fatal("remaining capacity")
	}
	if _, ok = p.Reserve(Datagram, 1); ok {
		t.Fatal("total cap exceeded")
	}
	if _, ok = p.Reserve(Stream, 1); ok {
		t.Fatal("stream cap exceeded")
	}
	setup, ok := p.ReserveSetup()
	if !ok {
		t.Fatal("setup")
	}
	if _, ok = p.ReserveSetup(); ok {
		t.Fatal("concurrent setup exceeded")
	}
	a()
	a()
	b()
	d()
	setup()
	setup()
	s := p.Snapshot()
	if s.ActiveSessions != 0 || s.ActiveStreams != 0 || s.ActiveDatagrams != 0 || s.ReservedBufferBytes != 0 || s.ActiveDestinationSetups != 0 || s.PeakSessions != 3 || s.PeakBufferBytes != 100 || s.BufferRejected != 1 || s.SessionRejected != 2 || s.SetupRejected != 1 {
		t.Fatal(s)
	}
}
func TestConcurrentReservations(t *testing.T) {
	p := New(Limits{Sessions: 8, StreamSessions: 6, DatagramSessions: 6, BufferBytes: 800, DestinationSetups: 2})
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			kind := Stream
			if i%2 == 0 {
				kind = Datagram
			}
			for j := 0; j < 100; j++ {
				if release, ok := p.Reserve(kind, 100); ok {
					release()
					release()
				}
				if release, ok := p.ReserveSetup(); ok {
					release()
				}
			}
		}(i)
	}
	wg.Wait()
	s := p.Snapshot()
	if s.ActiveSessions != 0 || s.ReservedBufferBytes != 0 || s.ActiveDestinationSetups != 0 || s.PeakSessions > 8 || s.PeakBufferBytes > 800 || s.PeakDestinationSetups > 2 {
		t.Fatal(s)
	}
	if DatagramBufferBytes(0) != 0 || DatagramBufferBytes(65508) != 0 || DatagramBufferBytes(65507) <= DatagramBufferBytes(1200) {
		t.Fatal("datagram accounting")
	}
}
