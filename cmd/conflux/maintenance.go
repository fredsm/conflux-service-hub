package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/fredsm/conflux-service-hub/internal/maintenance"
	"os"
)

func runMaintenance(ctx context.Context, action, database, keys, source, destination, kind string, confirm bool) error {
	var result any
	var e error
	switch action {
	case "check", "checkpoint":
		if source != "" || destination != "" || kind != "database" || confirm {
			return maintenance.ErrInvalid
		}
		if action == "check" {
			result, e = maintenance.Check(ctx, database)
		} else {
			result, e = maintenance.Checkpoint(ctx, database)
		}
	case "backup":
		if source != "" || destination == "" || (kind != "database" && kind != "recovery") || (kind == "recovery" && !confirm) {
			return maintenance.ErrInvalid
		}
		result, e = maintenance.Backup(ctx, database, keys, destination, kind)
	case "verify":
		if source == "" || destination != "" || kind != "database" || confirm {
			return maintenance.ErrInvalid
		}
		result, e = maintenance.Verify(ctx, source)
	case "restore":
		if source == "" || destination == "" || kind != "database" || !confirm {
			return maintenance.ErrInvalid
		}
		result, e = maintenance.Restore(ctx, source, keys, destination)
	default:
		return maintenance.ErrInvalid
	}
	if e != nil {
		return e
	}
	// Never print the manifest's key fingerprints or local paths.
	if m, ok := result.(maintenance.Manifest); ok {
		result = map[string]any{"kind": m.Kind, "schema": m.Schema, "files": len(m.Files), "verified": true}
	}
	if json.NewEncoder(os.Stdout).Encode(result) != nil {
		return fmt.Errorf("maintenance output failed")
	}
	return nil
}
