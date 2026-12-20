package connectivity

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"slices"
	"strings"
)

// PortRange is inclusive and nonzero.
type PortRange struct {
	First uint16 `json:"first"`
	Last  uint16 `json:"last"`
}

func (r PortRange) valid() bool            { return r.First != 0 && r.Last >= r.First }
func (r PortRange) contains(p uint16) bool { return p >= r.First && p <= r.Last }

// DestinationRoute narrows the global allowlist to correlated protocol,
// authority, port and address sets.
type DestinationRoute struct {
	ID           string      `json:"id"`
	Protocol     string      `json:"protocol"`
	Hosts        []string    `json:"hosts,omitempty"`
	HostSuffixes []string    `json:"host_suffixes,omitempty"`
	Ports        []uint16    `json:"ports,omitempty"`
	PortRanges   []PortRange `json:"port_ranges,omitempty"`
	CIDRs        []string    `json:"cidrs"`
}

// DestinationPolicy is a closed allowlist, optionally narrowed by route
// tuples and explicit deny lists. Deny always wins. Legacy behavior is
// unchanged when the new fields are absent.
type DestinationPolicy struct {
	AllowedHosts        []string           `json:"allowed_hosts"`
	AllowedCIDRs        []string           `json:"allowed_cidrs"`
	AllowedPorts        []uint16           `json:"allowed_ports"`
	AllowLoopback       bool               `json:"allow_loopback,omitempty"`
	AllowedHostSuffixes []string           `json:"allowed_host_suffixes,omitempty"`
	AllowedPortRanges   []PortRange        `json:"allowed_port_ranges,omitempty"`
	DeniedHosts         []string           `json:"denied_hosts,omitempty"`
	DeniedHostSuffixes  []string           `json:"denied_host_suffixes,omitempty"`
	DeniedCIDRs         []string           `json:"denied_cidrs,omitempty"`
	DeniedPorts         []uint16           `json:"denied_ports,omitempty"`
	DeniedPortRanges    []PortRange        `json:"denied_port_ranges,omitempty"`
	Routes              []DestinationRoute `json:"routes,omitempty"`
}

func validDestinationHosts(hosts, suffixes []string) bool {
	if len(hosts) > 64 || len(suffixes) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, h := range hosts {
		if !networkHost(h) || seen[h] {
			return false
		}
		seen[h] = true
	}
	clear(seen)
	for _, h := range suffixes {
		if !networkHost(h) || !strings.Contains(h, ".") || seen[h] {
			return false
		}
		if _, e := netip.ParseAddr(h); e == nil {
			return false
		}
		seen[h] = true
	}
	return true
}
func validDestinationPorts(ports []uint16, ranges []PortRange) bool {
	if len(ports) > 64 || len(ranges) > 32 {
		return false
	}
	seen := map[uint16]bool{}
	for _, p := range ports {
		if p == 0 || seen[p] {
			return false
		}
		seen[p] = true
	}
	rs := map[PortRange]bool{}
	for _, r := range ranges {
		if !r.valid() || rs[r] {
			return false
		}
		rs[r] = true
	}
	return true
}
func destinationHostMatches(host string, hosts, suffixes []string) bool {
	if slices.Contains(hosts, host) {
		return true
	}
	if _, e := netip.ParseAddr(host); e == nil {
		return false
	}
	for _, s := range suffixes {
		if strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}
func destinationPortMatches(port uint16, ports []uint16, ranges []PortRange) bool {
	if slices.Contains(ports, port) {
		return true
	}
	for _, r := range ranges {
		if r.contains(port) {
			return true
		}
	}
	return false
}
func destinationPrefixes(cidrs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		p, _ := netip.ParsePrefix(raw)
		out = append(out, p)
	}
	return out
}
func validDenyCIDRs(cidrs []string) bool {
	if len(cidrs) > MaxEgressCIDRs {
		return false
	}
	seen := map[netip.Prefix]bool{}
	for _, raw := range cidrs {
		p, e := netip.ParsePrefix(raw)
		if e != nil || p.Addr().Is4In6() || p.Masked() != p || p.String() != raw || seen[p] {
			return false
		}
		seen[p] = true
	}
	return true
}
func (p DestinationPolicy) Valid() bool {
	if len(p.AllowedHosts)+len(p.AllowedHostSuffixes) == 0 || len(p.AllowedPorts)+len(p.AllowedPortRanges) == 0 || len(p.AllowedCIDRs) == 0 ||
		!validDestinationHosts(p.AllowedHosts, p.AllowedHostSuffixes) || !validDestinationHosts(p.DeniedHosts, p.DeniedHostSuffixes) ||
		!validDestinationPorts(p.AllowedPorts, p.AllowedPortRanges) || !validDestinationPorts(p.DeniedPorts, p.DeniedPortRanges) ||
		!ValidEgressDefinition(p.AllowedCIDRs, p.AllowLoopback) || !validDenyCIDRs(p.DeniedCIDRs) || len(p.Routes) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, r := range p.Routes {
		if !ValidID(r.ID) || seen[r.ID] || (r.Protocol != TCPProtocol && r.Protocol != UDPProtocol) ||
			len(r.Hosts)+len(r.HostSuffixes) == 0 || len(r.Ports)+len(r.PortRanges) == 0 || len(r.CIDRs) == 0 || len(r.CIDRs) > 16 ||
			!validDestinationHosts(r.Hosts, r.HostSuffixes) || !validDestinationPorts(r.Ports, r.PortRanges) || !ValidEgressDefinition(r.CIDRs, p.AllowLoopback) {
			return false
		}
		seen[r.ID] = true
	}
	return true
}

// DestinationFence is an immutable per-authority routing snapshot. Each DNS
// answer must satisfy it and the transport's never-egress/protected fences.
type DestinationFence struct {
	allow, deny, route     []netip.Prefix
	loopback, requireRoute bool
}

func destinationContainsIP(ps []netip.Prefix, ip netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
func (f *DestinationFence) Allows(ip netip.Addr) bool {
	if f == nil || !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() {
		if !f.loopback {
			return false
		}
	} else if !ip.IsGlobalUnicast() || ip.IsLinkLocalUnicast() {
		return false
	}
	return destinationContainsIP(f.allow, ip) && !destinationContainsIP(f.deny, ip) && (!f.requireRoute || destinationContainsIP(f.route, ip))
}
func (p DestinationPolicy) Fence(e NetworkEndpoint) (*DestinationFence, error) {
	if !p.Valid() || !e.Valid() || !destinationHostMatches(e.Host, p.AllowedHosts, p.AllowedHostSuffixes) || !destinationPortMatches(e.Port, p.AllowedPorts, p.AllowedPortRanges) ||
		destinationHostMatches(e.Host, p.DeniedHosts, p.DeniedHostSuffixes) || destinationPortMatches(e.Port, p.DeniedPorts, p.DeniedPortRanges) {
		return nil, ErrInvalid
	}
	f := &DestinationFence{allow: destinationPrefixes(p.AllowedCIDRs), deny: destinationPrefixes(p.DeniedCIDRs), loopback: p.AllowLoopback, requireRoute: len(p.Routes) > 0}
	for _, r := range p.Routes {
		if r.Protocol == e.Protocol && destinationHostMatches(e.Host, r.Hosts, r.HostSuffixes) && destinationPortMatches(e.Port, r.Ports, r.PortRanges) {
			f.route = append(f.route, destinationPrefixes(r.CIDRs)...)
		}
	}
	if f.requireRoute && len(f.route) == 0 {
		return nil, ErrInvalid
	}
	if ip, err := netip.ParseAddr(e.Host); err == nil && !f.Allows(ip) {
		return nil, ErrInvalid
	}
	return f, nil
}

// AllowsEndpoint validates metadata without resolving DNS or dialing.
func (p DestinationPolicy) AllowsEndpoint(e NetworkEndpoint) bool {
	_, err := p.Fence(e)
	return err == nil
}

// UnmarshalJSON prevents duplicate (including case-folded) security fields
// from silently replacing deny lists or route constraints. Unknown fields
// are rejected even when an outer decoder delegates to this method.
func (p *DestinationPolicy) UnmarshalJSON(raw []byte) error {
	scan := json.NewDecoder(bytes.NewReader(raw))
	if err := scanDestinationJSON(scan, 0); err != nil {
		return ErrInvalid
	}
	if _, err := scan.Token(); err != io.EOF {
		return ErrInvalid
	}
	type wire DestinationPolicy
	var next wire
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&next); err != nil {
		return err
	}
	*p = DestinationPolicy(next)
	return nil
}
func scanDestinationJSON(dec *json.Decoder, depth int) error {
	if depth > 8 {
		return ErrInvalid
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('{'):
		seen := map[string]bool{}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok {
				return ErrInvalid
			}
			name = strings.ToLower(name)
			if seen[name] {
				return ErrInvalid
			}
			seen[name] = true
			if err = scanDestinationJSON(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return ErrInvalid
		}
	case json.Delim('['):
		for dec.More() {
			if err = scanDestinationJSON(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return ErrInvalid
		}
	case json.Delim('}'), json.Delim(']'):
		return ErrInvalid
	}
	return nil
}
