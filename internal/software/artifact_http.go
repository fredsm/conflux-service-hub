package software

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func artifactURL(r Registry, a AssetCandidate) (string, error) {
	switch r.Provider {
	case GitHub:
		n, e := strconv.ParseInt(a.ID, 10, 64)
		if e != nil || n <= 0 {
			return "", ErrInvalid
		}
		return "https://api.github.com/repos/" + r.Repository + "/releases/assets/" + a.ID, nil
	case Manifest:
		if validEndpoint(a.URL) && sameOrigin(r.Endpoint, a.URL) {
			return a.URL, nil
		}
	case HTTPS:
		if a.URL == r.Endpoint && validEndpoint(a.URL) {
			return a.URL, nil
		}
	}
	return "", ErrInvalid
}
func allowedGitHubAssetRedirect(u *url.URL) bool {
	if u == nil || u.Scheme != "https" || !port443(u) || u.User != nil || u.Fragment != "" || u.Opaque != "" || len(u.String()) > 8192 {
		return false
	}
	switch u.Hostname() {
	case "release-assets.githubusercontent.com", "objects.githubusercontent.com", "github-releases.githubusercontent.com":
		return true
	}
	return false
}

// Each hop has a fresh public-only numeric-IP transport. Redirects are never
// automatic, bearer credentials are sent only to the pinned original origin.
func artifactRequest(ctx context.Context, raw string, token []byte, github bool) (*http.Response, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || !port443(u) || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return nil, ErrInvalid
	}
	local, e := localMetadataAddresses()
	if e != nil {
		return nil, e
	}
	host := u.Hostname()
	dialer := net.Dialer{Timeout: 5 * time.Second, KeepAlive: -1}
	tr := &http.Transport{Proxy: nil, DisableCompression: true, DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 15 * time.Second, MaxResponseHeaderBytes: 64 << 10,
		DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
			h, p, err := net.SplitHostPort(addr)
			if err != nil || h != host || p != "443" || network != "tcp" {
				return nil, ErrProvider
			}
			dialCtx, cancel := context.WithTimeout(c, 5*time.Second)
			defer cancel()
			ips, err := resolveMetadata(dialCtx, net.DefaultResolver, host, local)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				conn, err := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(ip.String(), "443"))
				if err == nil {
					return conn, nil
				}
				if dialCtx.Err() != nil {
					break
				}
			}
			return nil, ErrProvider
		}}
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if e != nil {
		return nil, ErrProvider
	}
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("User-Agent", "CONFLUX-Software-Acquisition")
	if github {
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	if len(token) > 0 {
		if !metadataBearer.Match(token) || len(token) > 8192 {
			return nil, ErrInvalid
		}
		req.Header.Set("Authorization", "Bearer "+string(token))
		defer req.Header.Del("Authorization")
	}
	resp, e := client.Do(req)
	if e != nil {
		tr.CloseIdleConnections()
		return nil, ErrProvider
	}
	return resp, nil
}
func OpenArtifact(ctx context.Context, r Registry, a AssetCandidate, token []byte, guard func() error) (*http.Response, error) {
	if r.Validate() != nil || (r.Credential != nil) != (len(token) > 0) || guard == nil {
		return nil, ErrInvalid
	}
	raw, e := artifactURL(r, a)
	if e != nil {
		return nil, e
	}
	if e = guard(); e != nil {
		return nil, e
	}
	response, e := artifactRequest(ctx, raw, token, r.Provider == GitHub)
	if e != nil {
		return nil, e
	}
	if r.Provider == GitHub && (response.StatusCode == 302 || response.StatusCode == 303 || response.StatusCode == 307) {
		loc, e := response.Location()
		response.Body.Close()
		if e != nil || !allowedGitHubAssetRedirect(loc) {
			return nil, ErrProvider
		}
		if e = guard(); e != nil {
			return nil, e
		}
		response, e = artifactRequest(ctx, loc.String(), nil, false)
		if e != nil {
			return nil, e
		}
	}
	if response.StatusCode != 200 || response.ContentLength > MaxAcquisitionBytes || (a.Size > 0 && response.ContentLength >= 0 && response.ContentLength != a.Size) || (response.Header.Get("Content-Encoding") != "" && !strings.EqualFold(response.Header.Get("Content-Encoding"), "identity")) {
		response.Body.Close()
		return nil, ErrProvider
	}
	return response, nil
}
