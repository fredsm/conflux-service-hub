//go:build linux

package store

import "golang.org/x/sys/unix"

func stateDisk(path string) (DiskPressure, bool) {
	var st unix.Statfs_t
	if path == "" || unix.Statfs(path, &st) != nil || st.Bsize <= 0 || st.Blocks > uint64(1<<63-1)/uint64(st.Bsize) || st.Bavail > st.Blocks {
		return DiskPressure{}, false
	}
	return diskPressure(int64(st.Blocks)*int64(st.Bsize), int64(st.Bavail)*int64(st.Bsize))
}
