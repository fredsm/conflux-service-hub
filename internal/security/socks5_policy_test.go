package security

import "testing"

func TestSOCKS5PolicySelector(t *testing.T) {
	scope := Scope{Resource: "flux:proxy", Action: "connect"}
	p := PolicyDefinition{Name: "SOCKS5", Rules: []Rule{{Effect: "allow", Scope: scope, Methods: []string{SOCKS5ConnectMethod}}}}
	if !Evaluate([]PolicyDefinition{p}, AccessRequest{Scope: scope, Method: SOCKS5ConnectMethod}).Allowed {
		t.Fatal("SOCKS5 denied")
	}
	for _, method := range []string{TCPConnectMethod, ProxyConnectMethod, "CONNECT"} {
		if Evaluate([]PolicyDefinition{p}, AccessRequest{Scope: scope, Method: method}).Allowed {
			t.Fatal("selector collision", method)
		}
	}
	wildcard := PolicyDefinition{Name: "wildcard", Rules: []Rule{{Effect: "allow", Scope: scope}}}
	if Evaluate([]PolicyDefinition{wildcard}, AccessRequest{Scope: scope, Method: SOCKS5ConnectMethod}).Allowed {
		t.Fatal("implicit SOCKS grant")
	}
	wildcard.Rules[0].Effect = "deny"
	if Evaluate([]PolicyDefinition{p, wildcard}, AccessRequest{Scope: scope, Method: SOCKS5ConnectMethod}).Allowed {
		t.Fatal("wildcard deny ignored")
	}
	if ValidMethod(SOCKS5ConnectMethod) {
		t.Fatal("network selector accepted as HTTP method")
	}
}
