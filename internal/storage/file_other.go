//go:build !linux

package storage

func preparedFileScope(*fileScope) (FileScope, error) { return nil, ErrUnsupported }
