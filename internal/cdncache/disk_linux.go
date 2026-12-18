//go:build linux

package cdncache

import (
	"os"

	"golang.org/x/sys/unix"
)

// Keep spare space for SQLite, logs and unrelated state. Existing disk
// reservations are deliberately counted again against available blocks.
func diskRoom(root string, n, reserved int64) bool {
	var stat unix.Statfs_t
	if unix.Statfs(root, &stat) != nil || stat.Bsize <= 0 {
		return false
	}
	block := uint64(stat.Bsize)
	floor := max(uint64(1+(128<<20)/block), stat.Blocks/20)
	if stat.Bavail <= floor {
		return false
	}
	needed := uint64(n+reserved) / block
	if uint64(n+reserved)%block != 0 {
		needed++
	}
	return needed <= stat.Bavail-floor
}

// Anonymous inodes have no pathname, survive only while pinned, and cannot
// be read through another registered storage root or left behind on crash.
func anonymousFile(root string) (*os.File, error) {
	fd, err := unix.Open(root, unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "cdn-cache"), nil
}
