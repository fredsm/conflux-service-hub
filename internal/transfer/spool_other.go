//go:build !linux

package transfer

import "github.com/fredsm/conflux-service-hub/internal/storage"

func openSpool(string)(spool,error){return nil,storage.ErrUnsupported}
