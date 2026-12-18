// Package flux defines the shared control-plane vocabulary.
package flux

import (
	"encoding/json"
	"fmt"
	"regexp"
 "github.com/fredsm/conflux-service-hub/internal/vault"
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
 WorkerGroup string `json:"workerGroup,omitempty"`
 WorkerGroupRevision uint64 `json:"workerGroupRevision,omitempty"`
	SecretRefs []string `json:"secretRefs,omitempty"`
 ResourceRefs []string `json:"resourceRefs,omitempty"`
	PolicyRef string `json:"policyRef,omitempty"`
	RequestPipeline string `json:"requestPipeline,omitempty"`
	ResponsePipeline string `json:"responsePipeline,omitempty"`
 RequestPipelineRevision uint64 `json:"requestPipelineRevision,omitempty"`
 ResponsePipelineRevision uint64 `json:"responsePipelineRevision,omitempty"`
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
 if (d.WorkerGroup!="")!=(d.WorkerGroupRevision!=0) || d.WorkerGroupRevision>=1<<63 || (d.WorkerGroup!="" && (d.Runtime!=SharedWorker || !identifier.MatchString(d.WorkerGroup))) {return ErrPlacement}
	if (d.RequestPipelineRevision != 0 && (!identifier.MatchString(d.RequestPipeline) || d.RequestPipelineRevision >= 1<<63)) || (d.ResponsePipelineRevision != 0 && (!identifier.MatchString(d.ResponsePipeline) || d.ResponsePipelineRevision >= 1<<63)) { return fmt.Errorf("invalid pipeline revision pin") }
 if len(d.SecretRefs)>64{return fmt.Errorf("too many secret references")}
 seen:=map[string]bool{};for _,ref:=range d.SecretRefs{if _,ok:=vault.ReferenceID(ref);!ok||seen[ref]{return fmt.Errorf("invalid or duplicate secret reference")};seen[ref]=true}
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
