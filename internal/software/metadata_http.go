package software

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Discovery is deliberately public-Internet HTTPS only at this checkpoint.
// Private network sources need an explicit deployment-approved egress policy.
var deniedMetadataNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3ffe::/16"), netip.MustParsePrefix("3fff::/20"),
}
var publicV6 = netip.MustParsePrefix("2000::/3")

func publicMetadataIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (!ip.Is4() && !publicV6.Contains(ip)) {
		return false
	}
	for _, p := range deniedMetadataNetworks {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

type metadataResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

func resolveMetadata(ctx context.Context, resolver metadataResolver, host string, local map[netip.Addr]bool) ([]netip.Addr, error) {
	ips := []netip.Addr{}
	if ip, e := netip.ParseAddr(host); e == nil {
		ips = append(ips, ip)
	} else {
		var e error
		ips, e = resolver.LookupNetIP(ctx, "ip", host)
		if e != nil {
			return nil, ErrProvider
		}
	}
	if len(ips) == 0 || len(ips) > 16 {
		return nil, ErrProvider
	}
	for i, ip := range ips {
		if !publicMetadataIP(ip) || local[ip.Unmap()] {
			return nil, ErrProvider
		}
		ips[i] = ip.Unmap()
	}
	return ips, nil
}
func localMetadataAddresses() (map[netip.Addr]bool, error) {
	out := map[netip.Addr]bool{}
	addrs, e := net.InterfaceAddrs()
	if e != nil {
		return nil, ErrProvider
	}
	for _, a := range addrs {
		p, e := netip.ParsePrefix(a.String())
		if e != nil {
			return nil, ErrProvider
		}
		out[p.Addr().Unmap()] = true
	}
	return out, nil
}

var metadataBearer = regexp.MustCompile("^[A-Za-z0-9._~+/-]+=*$")

func metadataURL(r Registry, raw string) (*url.URL, error) {
	if r.Validate() != nil || len(raw) > 4096 {
		return nil, ErrInvalid
	}
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || !port443(u) || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return nil, ErrInvalid
	}
	switch r.Provider {
	case Manifest:
		if raw != r.Endpoint {
			return nil, ErrInvalid
		}
	case GitHub:
		if u.Host != "api.github.com" {
			return nil, ErrInvalid
		}
		prefix := "/repos/" + r.Repository + "/releases"
		if u.Path == prefix {
			switch u.RawQuery {
			case "per_page=30&page=1", "per_page=30&page=2", "per_page=30&page=3":
			default:
				return nil, ErrInvalid
			}
		} else if strings.HasPrefix(u.Path, prefix+"/tags/") {
			if u.RawQuery != "" || !validVersion(strings.TrimPrefix(u.Path, prefix+"/tags/")) {
				return nil, ErrInvalid
			}
		} else {
			return nil, ErrInvalid
		}
	default:
		return nil, ErrInvalid
	}
	return u, nil
}

// FetchMetadata is not a generic HTTP relay. Only the exact provider metadata
// routes are admitted, with no proxy, redirects, private destinations, or
// content decoding. DNS is validated once per dial and numeric IPs are used.
// Only sanitized errors escape; response bodies and credentials are not logged.
func FetchMetadata(ctx context.Context, r Registry, raw string, token []byte) ([]byte, error) {
	u, e := metadataURL(r, raw)
	if e != nil {
		return nil, e
	}
	if (r.Credential != nil) != (len(token) > 0) || len(token) > 8192 || (len(token) > 0 && !metadataBearer.Match(token)) {
		return nil, ErrInvalid
	}
 return fetchMetadataURL(ctx,u,token,r.Provider==GitHub,MaxMetadataBytes,"CONFLUX-Software-Discovery")
}

// FetchGitHubConfiguration permits only fixed Git data reads in a registered
// repository. It uses the same DNS pinning and TLS/redirect fences as release
// metadata, not the software registry or a generic relay.
func FetchGitHubConfiguration(ctx context.Context,repo,path string,token []byte)([]byte,error){
 if !repository.MatchString(repo)||len(path)>256||len(token)>8192||len(token)>0&&!metadataBearer.Match(token){return nil,ErrInvalid}
 if !gitDataPath.MatchString(path)||strings.Contains(path,"..")||strings.Contains(path,"//"){return nil,ErrInvalid}
 u:=&url.URL{Scheme:"https",Host:"api.github.com",Path:"/repos/"+repo+"/git/"+path}
 return fetchMetadataURL(ctx,u,token,true,2<<20,"CONFLUX-Git-Configuration")
}

var gitDataPath=regexp.MustCompile("^(ref/(heads|tags)/[A-Za-z0-9_][A-Za-z0-9_./-]*|(tags|commits|trees|blobs)/[0-9a-f]{40})$")

func fetchMetadataURL(ctx context.Context,u *url.URL,token []byte,github bool,maxBytes int,userAgent string)([]byte,error){
	local, e := localMetadataAddresses()
	if e != nil {
		return nil, e
	}
	host := u.Hostname()
	dialer := net.Dialer{Timeout: 5 * time.Second, KeepAlive: -1}
	tr := &http.Transport{Proxy: nil, DisableCompression: true, DisableKeepAlives: true,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host},
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 8 * time.Second, MaxResponseHeaderBytes: 64 << 10,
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
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if e != nil {
		return nil, ErrProvider
	}
	req.Header.Set("Accept", "application/json")
	if github {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	req.Header.Set("User-Agent", userAgent)
	if len(token) > 0 {
		req.Header.Set("Authorization", "Bearer "+string(token))
		defer req.Header.Del("Authorization")
	}
	resp, e := client.Do(req)
	if e != nil {
		return nil, ErrProvider
	}
	defer resp.Body.Close()
	if resp.StatusCode == 429 {
		return nil, ErrBusy
	}
	if resp.StatusCode == 404 {
		return nil, ErrNoRelease
	}
	if resp.StatusCode != 200 || resp.ContentLength > int64(maxBytes) || (resp.Header.Get("Content-Encoding") != "" && resp.Header.Get("Content-Encoding") != "identity") {
		return nil, ErrProvider
	}
	rawBody, e := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if e != nil {
		return nil, ErrProvider
	}
	if len(rawBody) > maxBytes {
		return nil, ErrLimit
	}
	return rawBody, nil
}
