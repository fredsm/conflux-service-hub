//go:build !linux

package cdncache

import "os"

func anonymousFile(string) (*os.File, error) { return nil, ErrUnavailable }
func diskRoom(string, int64, int64) bool     { return false }
