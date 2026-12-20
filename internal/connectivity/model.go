// Package connectivity defines configuration-only contracts for the service data
// plane. Validation never binds a socket, resolves DNS, or opens a storage path.
package connectivity

import (
	"errors"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

const (
	UpstreamKind = "upstream"
	StorageKind = "storage"
	CachePolicyKind = "cache-policy"
	FileShareKind = "file-share"
	ListenerKind = "listener"
	RouteKind = "route"
	CertificateKind = "certificate-profile"
	TrustKind = "trust"
	MaxDefinitions = 512
	MaxEnabledListeners = 32
)

var (
	ErrInvalid = errors.New("invalid connectivity definition")
	ErrConflict = errors.New("conflicting connectivity definition")
	ErrReference = errors.New("missing or incompatible connectivity reference")
	ErrTLSMaterial = errors.New("TLS material unavailable or invalid")
	idPattern = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")
	dnsLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
	pathPart = regexp.MustCompile("^[a-zA-Z0-9._~-]+$")
)

func ValidID(id string) bool { return idPattern.MatchString(id) }

type Upstream struct {
	Origin string `json:"origin"`
	AllowPlainHTTP bool `json:"allow_plain_http,omitempty"`
	TrustProfileID string `json:"trust_profile_id,omitempty"`
	ClientCertificateProfileID string `json:"client_certificate_profile_id,omitempty"`
	AllowedCIDRs []string `json:"allowed_cidrs,omitempty"`
	AllowLoopback bool `json:"allow_loopback,omitempty"`
}

type Storage struct {
	Root string `json:"root"`
	Writable bool `json:"writable,omitempty"`
	Backend string `json:"backend,omitempty"` // omitted means local (legacy metadata)
}

type Listener struct {
	Enabled bool `json:"enabled,omitempty"`
	Address string `json:"address"`
	Protocol string `json:"protocol"`
	CertificateProfileID string `json:"certificate_profile_id,omitempty"`
	ClientTrustProfileID string `json:"client_trust_profile_id,omitempty"`
 Network *NetworkListener `json:"network,omitempty"`
}

type Route struct {
	ListenerID string `json:"listener_id"`
	Host string `json:"host"`
	PathPrefix string `json:"path_prefix"`
	FluxID string `json:"flux_id"`
	Action string `json:"action"`
}

// Configuration is a closed union. New types must explicitly add validation
// and safe serialization; arbitrary settings and credential values are forbidden.
type Configuration struct {
	Upstream *Upstream `json:"upstream,omitempty"`
 NetworkEndpoint *NetworkEndpoint `json:"network_endpoint,omitempty"`
 DestinationPolicy *DestinationPolicy `json:"destination_policy,omitempty"`
	Storage *Storage `json:"storage,omitempty"`
	CachePolicy *CachePolicy `json:"cache_policy,omitempty"`
	FileShare *FileShare `json:"file_share,omitempty"`
	Listener *Listener `json:"listener,omitempty"`
	Route *Route `json:"route,omitempty"`
	Certificate *CertificateProfile `json:"certificate,omitempty"`
	Trust *TrustProfile `json:"trust,omitempty"`
}

type Definition struct {
	ID string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
	Configuration
}

func ValidKind(kind string) bool {
	switch kind {
	case UpstreamKind, StorageKind, CachePolicyKind, FileShareKind, ListenerKind, RouteKind, CertificateKind, TrustKind, NetworkEndpointKind, DestinationPolicyKind:
		return true
	}
	return false
}

func (d Definition) Validate() error {
	if !ValidID(d.ID) || strings.TrimSpace(d.Name) == "" || len(d.Name) > 128 || strings.IndexFunc(d.Name, unicode.IsControl) >= 0 {
		return ErrInvalid
	}
	n := 0
	for _, exists := range []bool{d.Upstream != nil, d.NetworkEndpoint != nil, d.DestinationPolicy != nil, d.Storage != nil, d.CachePolicy != nil, d.FileShare != nil, d.Listener != nil, d.Route != nil, d.Certificate != nil, d.Trust != nil} {
		if exists { n++ }
	}
	if n != 1 { return ErrInvalid }
	switch d.Kind {
	case UpstreamKind:
		if d.Upstream == nil || !validOrigin(*d.Upstream) { return ErrInvalid }
	case NetworkEndpointKind:
  if d.NetworkEndpoint==nil||!d.NetworkEndpoint.Valid(){return ErrInvalid}
 case DestinationPolicyKind:
  if d.DestinationPolicy==nil||!d.DestinationPolicy.Valid(){return ErrInvalid}
 case StorageKind:
		if d.Storage == nil || !d.Storage.Valid() { return ErrInvalid }
	case CachePolicyKind:
		if d.CachePolicy == nil || !d.CachePolicy.Valid() { return ErrInvalid }
	case FileShareKind:
		if d.FileShare == nil || !d.FileShare.Valid() { return ErrInvalid }
	case ListenerKind:
		if d.Listener == nil || !validListener(*d.Listener) { return ErrInvalid }
	case RouteKind:
		if d.Route == nil || !validRoute(*d.Route) { return ErrInvalid }
	case CertificateKind:
		if d.Certificate == nil || !d.Certificate.Valid() { return ErrInvalid }
	case TrustKind:
		if d.Trust == nil || !d.Trust.Valid() { return ErrInvalid }
	default:
		return ErrInvalid
	}
	return nil
}

// ValidHost admits canonical DNS names or IP literals without a port.
func ValidHost(host string) bool {return validHost(host)}

func validHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == "" && !addr.Is4In6() && !addr.IsUnspecified() && !addr.IsMulticast()
	}
	if host == "" || len(host) > 253 || host != strings.ToLower(host) { return false }
	for _, label := range strings.Split(host, ".") {
		if !dnsLabel.MatchString(label) { return false }
	}
	return true
}

func validOrigin(u Upstream) bool {
	if !ValidEgressDefinition(u.AllowedCIDRs,u.AllowLoopback) { return false }
	if len(u.Origin) > 512 || strings.ContainsAny(u.Origin, "%\\?#") { return false }
	v, err := url.Parse(u.Origin)
	if err != nil || v.User != nil || v.Opaque != "" || !validHost(v.Hostname()) || (v.Path != "" && v.Path != "/") || v.RawQuery != "" || v.Fragment != "" { return false }
	switch v.Scheme {
	case "https":
		if u.AllowPlainHTTP || !optionalID(u.TrustProfileID) || !optionalID(u.ClientCertificateProfileID) { return false }
	case "http":
		if !u.AllowPlainHTTP || u.TrustProfileID != "" || u.ClientCertificateProfileID != "" { return false }
	default:
		return false
	}
	host := v.Hostname()
	authority := host
	if strings.Contains(host, ":") { authority = "[" + host + "]" }
	if port := v.Port(); port != "" {
		p, e := strconv.ParseUint(port, 10, 16)
		if e != nil || p == 0 || strconv.FormatUint(p, 10) != port { return false }
		authority += ":" + port
	}
	return v.Host == authority
}

// Storage roots describe pre-mounted local paths, not a mount request. This
// lexical check does not establish filesystem safety or establish permission.
func validRoot(root string) bool {
	return len(root) <= 1024 && strings.HasPrefix(root, "/") && root != "/" &&
		path.Clean(root) == root && !strings.Contains(root, "\\") &&
		strings.IndexFunc(root, unicode.IsControl) < 0
}

func validListener(l Listener) bool {
	addr, err := netip.ParseAddrPort(l.Address)
	if err != nil || addr.Port() == 0 || addr.Addr().Zone() != "" || addr.Addr().Is4In6() || addr.Addr().IsMulticast() || addr.String() != l.Address { return false }
	if IsNetworkProtocol(l.Protocol){return validNetworkListener(l,addr)}
 if l.Network!=nil{return false}
 switch l.Protocol {
	case "https":
		return (!l.Enabled || l.CertificateProfileID != "") && optionalID(l.CertificateProfileID) && optionalID(l.ClientTrustProfileID) && (l.ClientTrustProfileID == "" || l.CertificateProfileID != "")
	case "http":
		// Plain service listeners are intentionally restricted to loopback.
		return addr.Addr().IsLoopback() && l.CertificateProfileID == "" && l.ClientTrustProfileID == ""
	default:
		return false
	}
}

// ValidPath rejects ambiguous encodings, dot segments, and empty segments.
// It is a deliberately narrow canonical path contract for the first router.
func ValidPath(p string) bool {
	if p == "/" { return true }
	if len(p) > 1024 || !strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") { return false }
	for _, part := range strings.Split(p[1:], "/") {
		if part == "." || part == ".." || !pathPart.MatchString(part) { return false }
	}
	return true
}

// ValidRequestPath permits a single trailing slash while preserving the
// canonical segment rules and strict configured route-prefix syntax.
func ValidRequestPath(p string) bool {
 if len(p)>1024{return false}
 if p!="/"&&strings.HasSuffix(p,"/"){p=strings.TrimSuffix(p,"/");if p=="/"{return false}}
 return ValidPath(p)
}

func validRoute(r Route) bool {
	if !ValidID(r.ListenerID) || !ValidID(r.FluxID) || (r.Host != "*" && !validHost(r.Host)) || !ValidPath(r.PathPrefix) { return false }
	switch r.Action {
	case "read", "write", "invoke", "webdav":
		return true
	}
	return false
}

// BindConflict conservatively reserves wildcard addresses on both families.
// Both HTTP and HTTPS require the same TCP socket namespace.
func BindConflict(a, b Listener) bool {
	x, e := netip.ParseAddrPort(a.Address)
	y, f := netip.ParseAddrPort(b.Address)
	if e != nil || f != nil { return true }
	// Empty protocol denotes a legacy/protected TCP reservation.
 if (a.Protocol==UDPProtocol)!=(b.Protocol==UDPProtocol){return false}
 return x.Port() == y.Port() && (x.Addr() == y.Addr() || x.Addr().IsUnspecified() || y.Addr().IsUnspecified())
}

// ValidateGraph validates the complete configured registry before persistence.
// A route may name a future Flux, but its listener must already exist.
// This never means the route is active or that its Flux is runnable.
func ValidateGraph(defs []Definition) error {
	if len(defs) > MaxDefinitions { return ErrInvalid }
	byID := make(map[string]Definition, len(defs))
	var listeners []Listener
 networkTargets:=map[string]bool{}
	enabled := 0
	type routeKey struct { listener, host, prefix string }
	routes := make(map[routeKey]bool)
	for _, d := range defs {
		if d.Validate() != nil { return ErrInvalid }
		if _, ok := byID[d.ID]; ok { return ErrConflict }
		byID[d.ID] = d
		if d.Listener != nil {
   if d.Listener.Network!=nil{
    id:=d.Listener.Network.FluxID
    if networkTargets[id]{return ErrConflict}
    networkTargets[id]=true
   }
   if d.Listener.Enabled { enabled++; if enabled > MaxEnabledListeners { return ErrInvalid } }
			for _, other := range listeners {
				if BindConflict(other, *d.Listener) { return ErrConflict }
			}
			listeners = append(listeners, *d.Listener)
		}
		if d.Route != nil {
			key := routeKey{d.Route.ListenerID, d.Route.Host, d.Route.PathPrefix}
			if routes[key] { return ErrConflict }
			routes[key] = true
		}
	}
	if err := validateFileShares(defs, byID); err != nil { return err }
	for _, d := range defs {
		if d.Route != nil {
			if target, ok := byID[d.Route.ListenerID]; !ok || target.Kind != ListenerKind || !IsHTTPListener(target.Listener.Protocol) { return ErrReference }
		}
		for _, ref := range d.ProfileReferences() {
			target, ok := byID[ref.ID]
			if !ok || target.Kind != ref.Kind { return ErrReference }
			if ref.Usage != "" && (target.Certificate == nil || target.Certificate.Usage != ref.Usage) { return ErrReference }
		}
	}
	return nil
}
