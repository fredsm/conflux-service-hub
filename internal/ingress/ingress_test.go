package ingress

import (
	"context"
	"testing"
)

func TestAddressContract(t *testing.T) {
	for _, pair := range [][2]string{{"tcp4", "127.0.0.1:8080"}, {"tcp6", "[::1]:8080"}, {"tcp4", "0.0.0.0:443"}, {"tcp6", "[::]:443"}} {
		if _, e := validateAddress(pair[0], pair[1]); e != nil {
			t.Fatal(pair, e)
		}
	}
	for _, pair := range [][2]string{{"tcp4", "127.0.0.1:0"}, {"tcp4", "localhost:443"}, {"tcp6", "127.0.0.1:443"}, {"tcp4", "[::ffff:127.0.0.1]:443"}, {"tcp6", "[fe80::1%eth0]:443"}, {"tcp4", "224.0.0.1:443"}, {"tcp", "127.0.0.1:443"}} {
		if _, e := validateAddress(pair[0], pair[1]); e == nil {
			t.Fatal("accepted", pair)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := Listen(ctx, "tcp4", "127.0.0.1:443"); e == nil {
		t.Fatal("cancelled launch accepted")
	}
}
