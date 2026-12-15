// Package flux defines the shared control-plane vocabulary.
package flux

import (
	"encoding/json"
	"fmt"
	"regexp"
)

type Runtime string

const (
	Embedded Runtime = "embedded"
	SharedWorker Runtime = "shared-worker"
	DedicatedWorker Runtime = "dedicated-worker"
	External Runtime = "external"
)

type State string

const (
	Stopped State = "stopped"
	Starting State = "starting"
	Running State = "running"
	Stopping State = "stopping"
	Failed State = "failed"
	Degraded State = "degraded"
)

type Definition struct {
	APIVersion string `json:"apiVersion"`
	ID string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
	Enabled bool `json:"enabled"`
	Runtime Runtime `json:"runtime"`
	ResourceRefs []string `json:"resourceRefs,omitempty"`
	PolicyRef string `json:"policyRef,omitempty"`
	RequestPipeline string `json:"requestPipeline,omitempty"`
	ResponsePipeline string `json:"responsePipeline,omitempty"`
	Settings json.RawMessage `json:"settings,omitempty"`
}

var identifier = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")

func (d Definition) Validate() error {
	if d.APIVersion != "conflux/v1alpha1" || !identifier.MatchString(d.ID) || d.Name == "" || !identifier.MatchString(d.Type) {
		return fmt.Errorf("invalid version, identifier, name or type")
	}
	switch d.Runtime {
	case Embedded, SharedWorker, DedicatedWorker, External:
	default:
		return fmt.Errorf("unknown runtime %q", d.Runtime)
	}
	if len(d.Settings) > 0 && !json.Valid(d.Settings) {
		return fmt.Errorf("invalid settings JSON")
	}
	return nil
}

type Capability struct {
	ID string `json:"id"`
	Name string `json:"name"`
	Category string `json:"category"`
	Available bool `json:"available"`
}
