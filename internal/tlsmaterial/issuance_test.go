package tlsmaterial

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestIssueLeafBoundaries(t *testing.T) {
	now := time.Unix(1800000000, 0)
	authority, e := GenerateAuthority(AuthorityRequest{CommonName: "Home root", Days: 30}, now)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(authority)
	_, roots, e := ParseCAKeypair(authority)
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AddCert(roots[0])
	wrong, e := GenerateAuthority(AuthorityRequest{CommonName: "Other root", Days: 30}, now)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(wrong)
	_, other, e := ParseCAKeypair(wrong)
	if e != nil {
		t.Fatal(e)
	}
	wrongPool := x509.NewCertPool()
	wrongPool.AddCert(other[0])
	server := SelfSignedRequest{Usage: "server", CommonName: "edge.home", Names: []string{"edge.home", "127.0.0.1"}, Days: 30}
	client := SelfSignedRequest{Usage: "client", CommonName: "device", Days: 10}
	for _, in := range []SelfSignedRequest{server, client} {
		raw, leaf, issuer, e := IssueLeaf(authority, in, now)
		if e != nil {
			t.Fatal(e)
		}
		defer clear(raw)
		if leaf.CA || leaf.SelfSigned || len(leaf.Usages) != 1 || leaf.Usages[0] != in.Usage || issuer.SHA256 != managedInfo(roots[0], 1).SHA256 || leaf.NotAfter > issuer.NotAfter || leaf.NotBefore < issuer.NotBefore || leaf.Serial == issuer.Serial {
			t.Fatal("invalid issued identity", leaf, issuer)
		}
		_, chain, e := ParseKeypair(raw)
		if e != nil {
			t.Fatal(e)
		}
		if len(chain) != 2 || chain[0].CheckSignatureFrom(roots[0]) != nil {
			t.Fatal("wrong chain")
		}
		if _, e = VerifyKeypair(raw, pool, in.Usage, in.Names, now); e != nil {
			t.Fatal(e)
		}
		if _, e = VerifyKeypair(raw, wrongPool, in.Usage, in.Names, now); e == nil {
			t.Fatal("wrong issuer accepted")
		}
		otherUsage := "client"
		var names []string
		if in.Usage == "client" {
			otherUsage = "server"
			names = []string{"edge.home"}
		}
		if _, e = VerifyKeypair(raw, pool, otherUsage, names, now); e == nil {
			t.Fatal("wrong purpose accepted")
		}
		if _, _, e = ParseCAKeypair(raw); e == nil {
			t.Fatal("issued leaf accepted as authority")
		}
		if in.Usage == "server" {
			if _, e = VerifyKeypair(raw, pool, "server", []string{"unrelated.home"}, now); e == nil {
				t.Fatal("wrong hostname accepted")
			}
		}
	}
	for _, in := range []SelfSignedRequest{
		{Usage: "ca", CommonName: "subordinate", Days: 1},
		{Usage: "server", CommonName: "missing SAN", Days: 1},
		{Usage: "server", CommonName: "wildcard", Names: []string{"*.home"}, Days: 1},
		{Usage: "server", CommonName: "duplicate", Names: []string{"edge.home", "edge.home"}, Days: 1},
		{Usage: "client", CommonName: "mixed", Names: []string{"edge.home"}, Days: 1},
		{Usage: "client", CommonName: "overlong", Days: 31},
		{Usage: "client", CommonName: "zero", Days: 0},
	} {
		if raw, _, _, e := IssueLeaf(authority, in, now); e == nil || raw != nil {
			clear(raw)
			t.Fatal("invalid request accepted", in)
		}
	}
	for _, at := range []time.Time{now.Add(-time.Hour), now.Add(25 * 24 * time.Hour), now.Add(30 * 24 * time.Hour)} {
		if raw, _, _, e := IssueLeaf(authority, client, at); e == nil || raw != nil {
			clear(raw)
			t.Fatal("not current or insufficient lifetime accepted", at)
		}
	}
	leaf, e := GenerateSelfSigned(client, now)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(leaf)
	if raw, _, _, e := IssueLeaf(leaf, client, now); e == nil || raw != nil {
		clear(raw)
		t.Fatal("TLS identity admitted as issuer")
	}
}
