package connectivity

import "net/netip"

const MaxEgressCIDRs = 32

// Empty CIDRs remain valid legacy configuration, but cannot be used to
// construct an outbound transport. CIDRs are canonical and never /0.
func ValidEgressDefinition(cidrs []string, loopback bool) bool {
	if len(cidrs)>MaxEgressCIDRs || (loopback && len(cidrs)==0) { return false }
	seen:=make(map[netip.Prefix]bool)
	for _,raw:=range cidrs {
		p,e:=netip.ParsePrefix(raw)
		if e!=nil||p.Bits()==0||p.Addr().Is4In6()||p.Masked()!=p||p.String()!=raw||seen[p]{return false}
		seen[p]=true
	}
	return true
}
