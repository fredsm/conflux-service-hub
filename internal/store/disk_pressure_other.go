//go:build !linux

package store

func stateDisk(string) (DiskPressure, bool) { return DiskPressure{}, false }
