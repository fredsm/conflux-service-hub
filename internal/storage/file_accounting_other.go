//go:build !linux

package storage

import "context"

func inspectAccounting(context.Context,*fileScope,bool)(Accounting,error){return Accounting{},ErrUnsupported}
