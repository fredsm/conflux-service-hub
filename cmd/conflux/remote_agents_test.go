package main

import "testing"

func TestAgentListenerOptIn(t *testing.T) {
	l, e := openAgentListener("", "", "", "")
	if e != nil || l != nil {
		t.Fatal(l, e)
	}
	for _, a := range []string{"0.0.0.0:9443", "127.0.0.1:0", "hostname:9443", "[::]:9443", "127.0.0.1:9443"} {
		if l, e = openAgentListener(a, "", "", ""); e == nil {
			t.Fatal("invalid config accepted", a, l)
		}
	}
	if l, e = openAgentListener("", "cert", "", ""); e == nil {
		t.Fatal("partial config accepted", l)
	}
}
