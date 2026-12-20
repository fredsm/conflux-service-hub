package security

import (
	"errors"
	"regexp"
	"strings"
)

var policyID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

func ValidPolicyID(id string)bool{return policyID.MatchString(id)}

// Scope is an exact resource/action pair. Management clients cannot gain
// administrative permissions through policy rules or wildcards.
type Scope struct {
	Resource string `json:"resource"`
	Action string `json:"action"`
}
func(s Scope) Valid()bool{
	switch s.Resource {
	case "management:system","management:library","management:fluxes","management:events":
		return s.Action=="read"
	}
	kind,id,ok:=strings.Cut(s.Resource,":")
	if ok&&kind=="software-target"{return ValidPolicyID(id)&&s.Action=="invoke"}
 if ok&&kind=="software-publication" {return ValidPolicyID(id)&&s.Action=="read"}
 if ok&&kind=="flux"&&s.Action=="connect"{return ValidPolicyID(id)}
 return ok&&(kind=="flux"||kind=="resource")&&ValidPolicyID(id)&&(s.Action=="read"||s.Action=="write"||s.Action=="invoke")
}
func ValidScopes(scopes []Scope)bool{
	if len(scopes)<1||len(scopes)>64{return false}
	seen:=map[Scope]bool{}
	for _,s:=range scopes{if !s.Valid()||seen[s]{return false};seen[s]=true}
	return true
}
func HasScope(scopes []Scope,wanted Scope)bool{
	for _,s:=range scopes{if s==wanted{return true}}
	return false
}

func ValidMethod(method string)bool{
	switch method{case "GET","HEAD","POST","PUT","PATCH","DELETE","OPTIONS","PROPFIND","MKCOL","MOVE":return true}
	return false
}
// TCPConnectMethod is a network policy selector, never an HTTP method.
const TCPConnectMethod="TCP_CONNECT"
const ProxyConnectMethod="PROXY_CONNECT"
const SOCKS5ConnectMethod="SOCKS5_CONNECT"
type AccessRequest struct {
	Scope
	Method string `json:"method"`
}
func(r AccessRequest)Valid()bool{
	if r.Scope.Action=="connect"{return r.Scope.Valid()&&(r.Method==TCPConnectMethod||r.Method==ProxyConnectMethod||r.Method==SOCKS5ConnectMethod)}
 return r.Scope.Valid()&&ValidMethod(r.Method)
}
type Rule struct {
	Effect string `json:"effect"`
	Scope
	Methods []string `json:"methods,omitempty"`
}
func(r Rule)valid()bool{
	if (r.Effect!="allow"&&r.Effect!="deny")||!r.Scope.Valid()||len(r.Methods)>10{return false}
	seen:=map[string]bool{}
	for _,m:=range r.Methods{if !(AccessRequest{Scope:r.Scope,Method:m}).Valid()||seen[m]{return false};seen[m]=true}
	return true
}
func(r Rule)matches(req AccessRequest)bool{
	if r.Scope!=req.Scope{return false}
	// Existing wildcard allow rules cannot implicitly grant newly introduced SOCKS5.
 if len(r.Methods)==0{return req.Method!=SOCKS5ConnectMethod||r.Effect=="deny"}
	for _,m:=range r.Methods{if m==req.Method{return true}}
	return false
}

type PolicyDefinition struct {
	Name string `json:"name"`
	Rules []Rule `json:"rules"`
}
func(p PolicyDefinition)Validate()error{
	if strings.TrimSpace(p.Name)==""||len(p.Name)>128||len(p.Rules)<1||len(p.Rules)>128{return errors.New("invalid policy name or rule count")}
	for _,r:=range p.Rules{if !r.valid(){return errors.New("invalid policy rule")}}
	return nil
}
type Decision struct {
	Allowed bool `json:"allowed"`
	Reason string `json:"reason"`
}
// Evaluate is deterministic, order-independent and fail closed on invalid
// input. A matching explicit deny wins across all enabled policies.
func Evaluate(policies []PolicyDefinition,req AccessRequest)Decision{
	if !req.Valid(){return Decision{false,"invalid_request"}}
	allow,deny:=false,false
	for _,p:=range policies{
		if p.Validate()!=nil{return Decision{false,"invalid_policy"}}
		for _,rule:=range p.Rules{
			if !rule.matches(req){continue}
			if rule.Effect=="deny"{deny=true}else{allow=true}
		}
	}
	if deny{return Decision{false,"explicit_deny"}}
	if allow{return Decision{true,"explicit_allow"}}
	return Decision{false,"no_matching_allow"}
}
