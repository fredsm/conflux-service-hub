//go:build !linux

package software

import "context"

func RunHostLifecycle(context.Context, string, LifecycleRequest) (LifecycleReceipt, error) {
	return LifecycleReceipt{}, ErrProvider
}
