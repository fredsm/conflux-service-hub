//go:build !linux

package workerproc

import (
	"context"

	"github.com/fredsm/conflux-service-hub/internal/workeripc"
)

const ChildArgument = "--worker-bootstrap"

func RunChild() error { return workeripc.ErrUnsupported }
func runProcess(context.Context, string, *workeripc.Broker, workeripc.Plan, func(int), func() bool) string {
	return "unsupported"
}
