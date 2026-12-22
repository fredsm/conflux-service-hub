package maintenance

import (
	"errors"
	"strconv"
	"time"
)

type Retention struct {
	Events, Traces     int
	CheckpointInterval time.Duration
	RemoteReceiptHours int
}

func ParseRetention(env func(string) string) (Retention, error) {
	r := Retention{}
	read := func(key string, def, min, max int, zero bool) (int, error) {
		raw := env(key)
		if raw == "" {
			return def, nil
		}
		n, e := strconv.Atoi(raw)
		if e != nil || strconv.Itoa(n) != raw || ((n < min || n > max) && !(zero && n == 0)) {
			return 0, errors.New("invalid maintenance retention configuration")
		}
		return n, nil
	}
	var e error
	if r.Events, e = read("CONFLUX_EVENT_RETENTION", 0, 1, 10000, false); e != nil {
		return r, e
	}
	if r.Traces, e = read("CONFLUX_TRACE_RETENTION", 2048, 1, 10000, false); e != nil {
		return r, e
	}
	if r.RemoteReceiptHours, e = read("CONFLUX_REMOTE_RECEIPT_RETENTION_HOURS", 24, 24, 720, false); e != nil {
		return r, e
	}
	n, e := read("CONFLUX_SQLITE_CHECKPOINT_MINUTES", 0, 5, 1440, true)
	r.CheckpointInterval = time.Duration(n) * time.Minute
	return r, e
}
