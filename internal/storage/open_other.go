//go:build !linux

package storage

import "github.com/fredsm/conflux-service-hub/internal/connectivity"

func openObject(connectivity.Storage, string) (Object, error) { return nil, ErrUnsupported }

func checkStorageRoot(connectivity.Storage) error { return ErrUnsupported }
