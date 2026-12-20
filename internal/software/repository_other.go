//go:build !linux

package software

import (
	"context"
	"os"
)

type Repository struct{}

func OpenRepository(string) (*Repository, error)                         { return nil, ErrProvider }
func (*Repository) Close() error                                         { return nil }
func (*Repository) Stage(string, bool) (*os.File, error)                 { return nil, ErrProvider }
func (*Repository) RemoveStage(string) error                             { return ErrProvider }
func (*Repository) Reserve(int64) error                                  { return ErrProvider }
func (*Repository) Promote(context.Context, string, string, int64) error { return ErrProvider }
func (*Repository) Recover(map[string]int64) error                       { return ErrProvider }

func (*Repository) OpenObject(context.Context, string, int64) (*os.File, error) {
	return nil, ErrProvider
}
func (*Repository) RemoveObject(string) error { return ErrProvider }
