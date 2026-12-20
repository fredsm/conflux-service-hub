package software

import (
	"net/url"
	"strings"
)

type OnlineTarget struct {
	ClientID   string `json:"client_id"`
	ControlURL string `json:"control_url"`
}

func (o OnlineTarget) Valid() bool {
	if !ValidID(o.ClientID) || len(o.ControlURL) > 512 {
		return false
	}
	u, e := url.Parse(o.ControlURL)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && !u.ForceQuery && u.Opaque == "" && (u.Path == "" || u.Path == "/") && u.RawPath == "" && !strings.ContainsAny(o.ControlURL, "\r\n\t\\")
}

type AgentClaim struct {
	Request LifecycleRequest `json:"request"`
	Mode    string           `json:"mode"`
}

func (c AgentClaim) Valid(t InstallTarget) bool {
	return (c.Mode == "execute" || c.Mode == "recover-only") && t.Lifecycle != nil && t.Lifecycle.Online != nil && c.Request.CheckTarget(t) == nil
}

type AgentAdmission struct {
	OperationID string `json:"operation_id"`
	RequestHash string `json:"request_hash"`
}

func (a AgentAdmission) Valid() bool { return ValidDigest(a.OperationID) && ValidDigest(a.RequestHash) }
