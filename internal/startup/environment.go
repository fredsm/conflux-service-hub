// Package startup centralizes command-line environment defaults. Explicit
// flags still take precedence through the standard flag parser.
package startup

import "os"

const (
	DatabaseEnv    = "CONFLUX_DATABASE"
	HealthEnv      = "CONFLUX_HEALTH_LISTEN"
	NativeDatabase = "/var/lib/conflux/conflux.db"
	HealthDefault  = "127.0.0.1:8444"
)

// Env distinguishes an unset variable from an explicitly empty one. Empty
// required values are rejected by the consuming command, not silently ignored.
func Env(name, fallback string) string {
	if value, ok := os.LookupEnv(name); ok {
		return value
	}
	return fallback
}
