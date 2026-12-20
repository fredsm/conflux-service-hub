package software

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

type lifecycleAgentHTTP struct {
	client      *http.Client
	base, token string
}

func newLifecycleAgentHTTP(t InstallTarget, token string) (*lifecycleAgentHTTP, error) {
	if !t.Valid() || t.Lifecycle == nil || t.Lifecycle.Online == nil || len(token) < 16 || len(token) > 256 || strings.ContainsAny(token, " \t\r\n") {
		return nil, ErrInvalid
	}
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DisableKeepAlives: true, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &lifecycleAgentHTTP{client: client, base: strings.TrimRight(t.Lifecycle.Online.ControlURL, "/") + "/management/v1/software/agent/targets/" + t.ID, token: token}, nil
}
func (a *lifecycleAgentHTTP) post(ctx context.Context, action string, input any, out any) (bool, error) {
	if action != "claim" && action != "admit" && action != "receipt" {
		return false, ErrInvalid
	}
	var body io.Reader
	if input != nil {
		raw, e := json.Marshal(input)
		if e != nil || len(raw) > 64<<10 {
			return false, ErrInvalid
		}
		body = bytes.NewReader(raw)
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, a.base+"/"+action, body)
	if e != nil {
		return false, ErrInvalid
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, e := a.client.Do(req)
	if e != nil {
		return false, ErrProvider
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return false, nil
	}
	if resp.StatusCode != http.StatusOK || out == nil {
		return false, ErrDeniedAgent
	}
	if e = ReadInstallJSON(resp.Body, out); e != nil {
		return false, e
	}
	return true, nil
}

// Deliberately generic: do not expose remote response bodies or credentials.
var ErrDeniedAgent = errAgentDenied{}

type errAgentDenied struct{}

func (errAgentDenied) Error() string { return "software agent admission denied" }
