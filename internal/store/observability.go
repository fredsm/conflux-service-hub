package store

// DatabaseMetrics contains only in-process database/sql connection statistics.
type DatabaseMetrics struct {
	MaxConnections   int   `json:"max_connections"`
	Open             int   `json:"open"`
	InUse            int   `json:"in_use"`
	Idle             int   `json:"idle"`
	WaitCount        int64 `json:"wait_count"`
	WaitMilliseconds int64 `json:"wait_milliseconds"`
}

func (s *Store) DatabaseMetrics() DatabaseMetrics {
	d := s.db.Stats()
	return DatabaseMetrics{d.MaxOpenConnections, d.OpenConnections, d.InUse, d.Idle, d.WaitCount, d.WaitDuration.Milliseconds()}
}
