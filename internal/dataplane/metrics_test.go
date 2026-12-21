package dataplane

import (
	"sync"
	"testing"
)

func TestConcurrentMetricsAreBoundedAndBalanced(t *testing.T) {
	c := &listenerCounters{}
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.beginConnection()
			c.beginRequest()
			c.rejected("authentication_required")
			dec(&c.activeRequests)
			dec(&c.activeConnections)
		}()
	}
	wg.Wait()
	s := c.snapshot()
	if s.Requests != 200 || s.Connections != 200 || s.AuthenticationDenied != 200 || s.ActiveRequests != 0 || s.ActiveConnections != 0 || s.PeakRequests < 1 || s.PeakConnections < 1 || s.PeakRequests > 200 || s.PeakConnections > 200 {
		t.Fatalf("counter snapshot: %+v", s)
	}
}

func TestNetworkSecurityCounters(t *testing.T) {
	c := &listenerCounters{}
	c.abuseRejected.Add(2)
	c.policyRecheckDenied.Add(3)
	c.destinationDialFailed.Add(4)
	c.udpAmplificationRejected.Add(5)
	s := c.snapshot()
	if s.AbuseRejected != 2 || s.PolicyRecheckDenied != 3 || s.DestinationDialFailed != 4 || s.UDPAmplificationRejected != 5 {
		t.Fatal(s)
	}
}
