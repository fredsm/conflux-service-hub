package flux

import "encoding/json"

// WorkerStaticSettings is the initial executable worker capability. It
// deliberately rejects every dependency requiring a cross-process grant,
// pipeline, storage, network, or revocation adapter.
func WorkerStaticSettings(d Definition) (DirectSettings, error) {
	if !IsWorkerRuntime(d.Runtime) || d.Type != DirectHandlerType || len(d.ResourceRefs) != 0 || len(d.SecretRefs) != 0 || d.PolicyRef != "" || d.RequestPipeline != "" || d.ResponsePipeline != "" || d.RequestPipelineRevision != 0 || d.ResponsePipelineRevision != 0 {
		return DirectSettings{}, ErrPlacement
	}
	metadata, e := DraftSettingsDefinition(d)
	if e != nil {
		return DirectSettings{}, e
	}
	s, e := DirectSettingsFor(metadata)
	if e != nil || s.Mode != "static" {
		return DirectSettings{}, ErrPlacement
	}
	raw, e := json.Marshal(s)
	if e != nil || len(raw) > 16<<10 {
		return DirectSettings{}, ErrPlacement
	}
	return s, nil
}
