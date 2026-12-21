// Package schema defines the supported on-disk database format.
package schema

const (
	Legacy  = 3
	Current = 20
)

func Supported(version int) bool { return version >= Legacy && version <= Current }
