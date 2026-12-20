//go:build !linux

package software

import "context"

func RunOnlineLifecycle(context.Context, string) (*LifecycleReceipt, error) { return nil, ErrProvider }
