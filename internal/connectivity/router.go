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
	if r == nil || !ValidID(listener) || !validHost(host) || (!ValidRequestPath(p) && !ValidDAVPath(p)) { return Route{}, false }
	var best Route
	found := false
	for _, route := range r.routes {
		if route.ListenerID != listener || (route.Host != "*" && route.Host != host) || !pathMatches(route.PathPrefix, p) { continue }
		if !found || (best.Host == "*" && route.Host != "*") ||
			((best.Host == "*") == (route.Host == "*") && len(route.PathPrefix) > len(best.PathPrefix)) {
			best, found = route, true
		}
	}
	if found && best.Action!="webdav" && !ValidRequestPath(p) { return Route{},false }
	return best, found
}


// ReservedServicePath identifies the disjoint management/probe namespaces.
// The same predicate is used by actual admission and configuration preview.
func ReservedServicePath(p string)bool{
	for _,prefix:=range []string{"/management","/internal","/healthz","/ui","/auth.js"}{
		if pathMatches(prefix,p){return true}
	}
	return false
}

// MethodAllowed is the route action boundary, in addition to client policy.
func(r Route) MethodAllowed(method string)bool{
	if r.Action=="webdav" { return DAVAction(method)!="" }
	switch method{
	case "GET","HEAD","OPTIONS":return r.Action=="read"||r.Action=="invoke"
	case "POST","PUT","PATCH","DELETE":return r.Action=="write"||r.Action=="invoke"
	default:return false
	}
}
