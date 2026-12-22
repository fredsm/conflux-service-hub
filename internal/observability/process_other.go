//go:build !linux

package observability

func processOS() (*uint64, *float64) { return nil, nil }
