package security

import "testing"

func TestForwardConnectPolicySelector(t *testing.T) {
	scope := Scope{Resource: "flux:forward", Action: "connect"}
	p := PolicyDefinition{Name: "forward", Rules: []Rule{{Effect: "allow", Scope: scope, Methods: []string{ProxyConnectMethod}}}}
	if p.Validate() != nil || !Evaluate([]PolicyDefinition{p}, AccessRequest{Scope: scope, Method: ProxyConnectMethod}).Allowed {
		t.Fatal("forward CONNECT denied")
	}
	if ValidMethod(ProxyConnectMethod) || ValidMethod("CONNECT") || Evaluate([]PolicyDefinition{p}, AccessRequest{Scope: scope, Method: TCPConnectMethod}).Allowed {
		t.Fatal("selector leaked into another capability")
	}
}
