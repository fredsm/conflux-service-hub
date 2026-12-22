package diagnostics

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
)

type loggerConfig struct {
	logger *slog.Logger
	levels map[string]slog.Level
}

var activeLogger atomic.Pointer[loggerConfig]

// ConfigureLogging installs a JSON stderr sink for known lifecycle modules.
// An empty spec defaults all modules to info. Invalid specs fail closed.
// It never accepts arbitrary log attributes, raw error text or identifiers.
func ConfigureLogging(w io.Writer, spec string) error {
	levels := map[string]slog.Level{"core": slog.LevelInfo, "orchestrator": slog.LevelInfo, "dataplane": slog.LevelInfo}
	seen := map[string]bool{}
	if spec != "" {
		for _, part := range strings.Split(spec, ",") {
			module, level, ok := strings.Cut(part, "=")
			if _, known := levels[module]; !ok || !known || seen[module] {
				return errors.New("invalid CONFLUX_LOG_LEVELS")
			}
			seen[module] = true
			switch level {
			case "debug":
				levels[module] = slog.LevelDebug
			case "info":
				levels[module] = slog.LevelInfo
			case "warn":
				levels[module] = slog.LevelWarn
			case "error":
				levels[module] = slog.LevelError
			default:
				return errors.New("invalid CONFLUX_LOG_LEVELS")
			}
		}
	}
	activeLogger.Store(&loggerConfig{slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug})), levels})
	return nil
}

// LogLifecycle is an allowlisted sink; identifiers are confined to the
// authenticated journal, not the host log. No errors are formatted.
func LogLifecycle(module, action string, success bool) {
	if !validAction(module, action) {
		return
	}
	c := activeLogger.Load()
	if c == nil {
		return
	}
	level := slog.LevelInfo
	if action == "reconcile" && success {
		level = slog.LevelDebug
	}
	if !success {
		level = slog.LevelWarn
	}
	if module == "core" && action == "stopped" && !success {
		level = slog.LevelError
	}
	if level < c.levels[module] {
		return
	}
	c.logger.Log(context.Background(), level, "lifecycle", "module", module, "action", action, "success", success)
}
