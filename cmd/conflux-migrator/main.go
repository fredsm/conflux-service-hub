// conflux-migrator is a local one-shot migration utility, not a service.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/store"
)

func run() error {
	action := flag.String("action", "", "capabilities, inspect, plan, initialize, migrate, validate")
	workspace := flag.String("workspace", "", "absolute private workspace containing conflux.db and matching copied Vault keys")
	expected := flag.Int("source-schema", -1, "expected source schema for initialize or migrate")
	confirm := flag.Bool("confirm-staged-copy", false, "confirm database is offline, isolated and backed up")
	flag.Parse()
	if flag.NArg() != 0 {
		return errors.New("unexpected migration arguments")
	}
	if *action == "capabilities" {
		if *workspace != "" || *expected != -1 || *confirm {
			return errors.New("unexpected capabilities arguments")
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"migration_protocol": store.MigrationProtocol, "target_schema": store.SchemaVersion, "minimum_source_schema": 1, "initialize_schema": 0, "actions": []string{"inspect", "plan", "initialize", "migrate", "validate"}})
	}
	if os.Geteuid() == 0 {
		return errors.New("run migration utility as the unprivileged workspace owner")
	}
	if (*action == "migrate" || *action == "initialize") != *confirm {
		return errors.New("explicit confirmation required only for mutations")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	r, e := store.RunMigration(ctx, *workspace, *action, *expected)
	if e != nil {
		return fmt.Errorf("migration %s failed: %w", *action, e)
	}
	return json.NewEncoder(os.Stdout).Encode(r)
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
