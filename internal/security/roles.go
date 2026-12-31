package security

const (
	UserRead Permission = "management.users.read"
	UserWrite Permission = "management.users.write"
	RoleWrite Permission = "management.roles.write"
	SessionRead Permission = "management.sessions.read"
	SessionRevoke Permission = "management.sessions.revoke"
	AuditRead Permission = "management.audit.read"
	FluxWrite Permission = "management.flux.write"
	ClientWrite Permission = "management.clients.write"
	PolicyWrite Permission = "management.policies.write"
	CertificateIssue Permission = "management.certificates.issue"
	CAWrite Permission = "management.certificate-authorities.write"
	VaultWrite Permission = "management.vault.write"
	SystemWrite Permission = "management.system.write"
	ConnectivityRead Permission = "management.connectivity.read"
	ConnectivityWrite Permission = "management.connectivity.write"
 GitRead Permission = "management.git.read"
 GitWrite Permission = "management.git.write"
 GitTrustWrite Permission = "management.git.trust.write"
 TopologyRead Permission = "management.topology.read"
 RemoteAgentWrite Permission = "management.remote-agents.write"
 TopologyWrite Permission = "management.topology.write"
 BlueprintRead Permission = "management.blueprints.read"
 BlueprintWrite Permission = "management.blueprints.write"
 SoftwareRead Permission = "management.software.read"
 SoftwareRegistryWrite Permission = "management.software.registry.write"
 SoftwareTrustWrite Permission = "management.software.trust.write"
 // Runtime permissions are granted only as their respective operations become available.
 SoftwareAcquire Permission = "management.software.release.acquire"
 SoftwarePublish Permission = "management.software.artifact.publish"
 SoftwareDeploy Permission = "management.software.deployment.execute"
 SoftwareRollback Permission = "management.software.deployment.rollback"
)

const (
	Administrator = "administrator"
	Operator = "operator"
	Viewer = "viewer"
	SecurityAdministrator = "security-administrator"
)

type Role struct {
	ID string `json:"id"`
	Name string `json:"name"`
	Permissions []Permission `json:"permissions"`
}

// Roles are built-in and explicit. No wildcard permission or custom role
// editing exists; future actions must be assigned deliberately.
func Roles() []Role {
	read := []Permission{SystemRead, LibraryRead, FluxRead, EventsRead, SoftwareRead, BlueprintRead, TopologyRead}
	combine := func(extra ...Permission) []Permission {
		return append(append([]Permission{}, read...), extra...)
	}
	return []Role{
		{Administrator, "Administrator", combine(UserRead, UserWrite, RoleWrite, SessionRead, SessionRevoke, AuditRead, FluxWrite, ClientWrite, PolicyWrite, VaultWrite, CAWrite, CertificateIssue, SystemWrite, ConnectivityRead, ConnectivityWrite, SoftwareRegistryWrite, SoftwareTrustWrite, SoftwareAcquire, SoftwarePublish, SoftwareDeploy, SoftwareRollback, BlueprintWrite, GitRead, GitWrite, GitTrustWrite, TopologyWrite, RemoteAgentWrite)},
		{Operator, "Operator", combine(FluxWrite, ConnectivityRead)},
		{Viewer, "Viewer", combine()},
		{SecurityAdministrator, "Security Administrator", combine(UserRead, UserWrite, SessionRead, SessionRevoke, AuditRead, ClientWrite, PolicyWrite, VaultWrite, ConnectivityRead, SoftwareTrustWrite, GitRead, GitTrustWrite)},
	}
}

func ValidRole(id string) bool {
	for _, r := range Roles() { if r.ID == id { return true } }
	return false
}
