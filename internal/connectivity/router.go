package connectivity

import "strings"

// Router holds a validated copy of route definitions. Match is a configuration
// preview only: callers must still authenticate, authorize, and resolve a live Flux.
type Router struct {
	routes []Route
}

func CompileRouter(defs []Definition) (*Router, error) {
	if err := ValidateGraph(defs); err != nil { return nil, err }
	r := &Router{}
	for _, d := range defs {
		if d.Route != nil { r.routes = append(r.routes, *d.Route) }
	}
	return r, nil
}

func pathMatches(prefix, p string) bool {
	return prefix == "/" || prefix == p || strings.HasPrefix(p, prefix + "/")
}

// Match accepts an already canonical host (without port) and canonical path.
// Exact host beats wildcard; within one host class the longest prefix wins.
// Missing, invalid, and unmatched input never produces a default route.
func (r *Router) Match(listener, host, p string) (Route, bool) {
	if r == nil || !ValidID(listener) || !validHost(host) || !ValidPath(p) { return Route{}, false }
	var best Route
	found := false
	for _, route := range r.routes {
		if route.ListenerID != listener || (route.Host != "*" && route.Host != host) || !pathMatches(route.PathPrefix, p) { continue }
		if !found || (best.Host == "*" && route.Host != "*") ||
			((best.Host == "*") == (route.Host == "*") && len(route.PathPrefix) > len(best.PathPrefix)) {
			best, found = route, true
		}
	}
	return best, found
}
