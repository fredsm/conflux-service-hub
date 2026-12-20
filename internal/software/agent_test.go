package software

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type agentRoundTripper func(*http.Request) (*http.Response, error)

func (f agentRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestAgentEndpointAndAdmission(t *testing.T) {
	target, p, next, key := lifecycleFixture(t)
	target.Lifecycle.Online = &OnlineTarget{ClientID: "host-one", ControlURL: "https://core.example.test"}
	p.TargetFingerprint = target.Fingerprint()
	next.TargetFingerprint = target.Fingerprint()
	req := LifecycleRequest{ID: strings.Repeat("b", 64), Sequence: 2, Kind: "activate", TargetFingerprint: target.Fingerprint(), Plan: next, Previous: &p}
	b := &fakeLifecycle{selected: &p}
	j := LifecycleJournal{Sequence: 1, Active: &p}
	r, e := runLifecycleAdmitted(context.Background(), b, j, req, target, key, true, nil)
	if e != nil || r.Status != "cancelled" || r.Verify(req, target) != nil || b.stops != 0 || !samePlan(b.journal.Active, &p) {
		t.Fatal(r, e, b.stops)
	}
	// Revocation after the journal is durable causes local recovery, not a candidate start.
	b = &fakeLifecycle{selected: &p}
	checks := 0
	admit := func(context.Context) error {
		checks++
		if checks >= 3 {
			return ErrDeniedAgent
		}
		return nil
	}
	r, e = runLifecycleAdmitted(context.Background(), b, j, req, target, key, false, admit)
	if e != nil || r.Status != "rolled-back" || b.journal.Pending != nil || !samePlan(b.journal.Active, &p) {
		t.Fatal(r, e)
	}
	for _, bad := range []string{"http://core.example.test", "https://user:pass@core.example.test", "https://core.example.test/path", "https://core.example.test/?token=x", "https://core.example.test/#fragment"} {
		if (OnlineTarget{ClientID: "host-one", ControlURL: bad}).Valid() {
			t.Fatal("unsafe endpoint accepted", bad)
		}
	}
	a, e := newLifecycleAgentHTTP(target, "opaque-bearer-token-for-test")
	if e != nil {
		t.Fatal(e)
	}
	calls := 0
	a.client.Transport = agentRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != "https://core.example.test/management/v1/software/agent/targets/"+target.ID+"/claim" || r.Header.Get("Authorization") != "Bearer opaque-bearer-token-for-test" || r.Method != "POST" {
			t.Fatal("incorrect target request")
		}
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://other.example.test/"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	if _, e = a.post(context.Background(), "claim", nil, new(AgentClaim)); e == nil || calls != 1 {
		t.Fatal("redirect accepted", calls, e)
	}
}
