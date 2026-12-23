package updater

import "os"

// LocalInstallPending fences native update mutations after an interrupted
// installer run, even after its process lock has been released. The broker
// may start for readiness and status, but cannot enqueue a new operation.
func LocalInstallPending(root string) bool {
	if root != "/opt/conflux" {
		return false
	}
	_, err := os.Lstat("/var/lib/conflux-install/pending")
	return !os.IsNotExist(err)
}
