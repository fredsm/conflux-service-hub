//go:build !linux

package software

import (
	"context"
	"io"
)

func LoadInstallTargets() ([]InstallTarget, error)  { return nil, ErrProvider }
func CheckDeploymentHost() ([]InstallTarget, error) { return nil, ErrProvider }
func InstallAgent(context.Context, string, InstallPlan, io.Reader) (InstallResult, error) {
	return InstallResult{}, ErrProvider
}
