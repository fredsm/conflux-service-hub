package store

type DiskPressure struct {
	TotalBytes     int64 `json:"total_bytes"`
	AvailableBytes int64 `json:"available_bytes"`
	ReserveBytes   int64 `json:"reserve_bytes"`
	Low            bool  `json:"low"`
}

func diskPressure(total, available int64) (DiskPressure, bool) {
	if total <= 0 || available < 0 || available > total {
		return DiskPressure{}, false
	}
	reserve := max(int64(128<<20), total/20)
	return DiskPressure{total, available, reserve, available < reserve}, true
}

// StateDisk reports the filesystem containing SQLite, with no pathname.
// Read-only; transaction durability and file-service quota checks are unchanged.
func (s *Store) StateDisk() (DiskPressure, bool) { return stateDisk(s.stateDirectory) }
