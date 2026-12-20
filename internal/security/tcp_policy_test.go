package security

import "testing"

func TestTCPConnectPolicyIsNotHTTP(t *testing.T) {
	s := Scope{Resource: "flux:proxy", Action: "connect"}
	p := PolicyDefinition{Name: "network", Rules: []Rule{{Effect: "allow", Scope: s, Methods: []string{TCPConnectMethod}}}}
	if p.Validate() != nil || !Evaluate([]PolicyDefinition{p}, AccessRequest{Scope: s, Method: TCPConnectMethod}).Allowed {
		t.Fatal("TCP policy rejected")
	}
	if ValidMethod(TCPConnectMethod) || ValidMethod("CONNECT") || Evaluate([]PolicyDefinition{p}, AccessRequest{Scope: s, Method: "POST"}).Allowed {
		t.Fatal("network method escaped HTTP boundary")
	}
	http := Scope{Resource: "flux:proxy", Action: "invoke"}
	if (AccessRequest{Scope: http, Method: TCPConnectMethod}).Valid() {
		t.Fatal("HTTP scope usable for TCP")
	}
}
