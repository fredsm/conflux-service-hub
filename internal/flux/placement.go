package flux

import (
	"errors"
	"strings"
	"unicode/utf8"
)

var ErrPlacement = errors.New("invalid or unavailable execution placement")

const MaxWorkerGroups = 32
const MaxWorkerGroupFluxes = 64

// WorkerGroup describes desired shared-process placement and resource limits.
// It does not identify a process, command, socket, user, or executable.
// Limits are configuration only until independent workers are enabled.
type WorkerGroup struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Enabled         bool   `json:"enabled"`
	MaxFluxes       int    `json:"max_fluxes"`
	MemoryBytes     int64  `json:"memory_bytes"`
	CPUQuotaPercent int    `json:"cpu_quota_percent"`
}

func (g WorkerGroup) Validate() error {
	if !identifier.MatchString(g.ID) || !utf8.ValidString(g.Name) || strings.TrimSpace(g.Name) == "" || len(g.Name) > 128 ||
		g.MaxFluxes < 1 || g.MaxFluxes > MaxWorkerGroupFluxes ||
		(g.MemoryBytes != 0 && (g.MemoryBytes < 64<<20 || g.MemoryBytes > 64<<30)) ||
		g.CPUQuotaPercent < 0 || g.CPUQuotaPercent > 6400 {
		return ErrPlacement
	}
	return nil
}

func IsWorkerRuntime(mode Runtime) bool { return mode == SharedWorker || mode == DedicatedWorker }

// WorkerCandidate identifies settings contracts eligible for future worker
// execution. This is not runtime availability or authorization. All file
// protocols stay embedded until coordinated transfer/storage admission exists.
func WorkerCandidate(kind string) bool {
	return IsHTTPType(kind) || IsDirectType(kind) || kind == CDNType
}

// ValidatePlacement applies stricter rules to new placements than the legacy
// definition decoder. Old drafts with unassigned shared mode remain readable.
func (d Definition) ValidatePlacement() error {
	if err := d.Validate(); err != nil {
		return err
	}
	if IsWorkerRuntime(d.Runtime) && !WorkerCandidate(d.Type) {
		return ErrPlacement
	}
	if d.Runtime == SharedWorker && (d.WorkerGroup == "" || d.WorkerGroupRevision == 0) {
		return ErrPlacement
	}
	return nil
}

// DraftSettingsDefinition is a metadata-validation projection only. The
// original definition (including placement) must be persisted and used for
// activation. It must NEVER be passed to a runtime factory for execution.
func DraftSettingsDefinition(d Definition) (Definition, error) {
	if err := d.ValidatePlacement(); err != nil {
		return Definition{}, err
	}
	if IsWorkerRuntime(d.Runtime) {
		d.Runtime = Embedded
		d.WorkerGroup = ""
		d.WorkerGroupRevision = 0
	}
	return d, nil
}
