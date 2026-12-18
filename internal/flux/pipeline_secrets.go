package flux

import "github.com/fredsm/conflux-service-hub/internal/processing"

// ValidatePipelineSecrets requires an exact union of key dependencies and
// upstream credentials. A pinned pipeline cannot introduce undeclared refs.
func ValidatePipelineSecrets(d Definition, plans ...*processing.Plan) error {
	if !IsHTTPType(d.Type) && !IsDirectType(d.Type) {
		return nil
	}
	refs := map[string]bool{}
	if IsHTTPType(d.Type) {
		s, err := HTTPSettingsFor(d)
		if err != nil {
			return err
		}
		if s.AuthRef != "" {
			refs[s.AuthRef] = true
		}
	}
	for _, p := range plans {
		for _, u := range p.CryptoUses() {
			refs[u.Config.KeyRef] = true
		}
	}
	if len(refs) != len(d.SecretRefs) {
		return processing.ErrDefinition
	}
	for _, ref := range d.SecretRefs {
		if !refs[ref] {
			return processing.ErrDefinition
		}
	}
	return nil
}
