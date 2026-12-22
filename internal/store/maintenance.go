package store

import (
	"context"
	"errors"
	"github.com/fredsm/conflux-service-hub/internal/maintenance"
	"time"
)

func (s *Store) PassiveCheckpoint(ctx context.Context) error {
	_, err := maintenance.Passive(ctx, s.db)
	return err
}

func (s *Store) SetRemoteReceiptRetention(hours int) error {
	if hours < 24 || hours > 720 {
		return errors.New("invalid remote receipt retention")
	}
	s.remoteReceiptHours.Store(int64(hours))
	return nil
}
func (s *Store) remoteReceiptRetention() time.Duration {
	n := s.remoteReceiptHours.Load()
	if n == 0 {
		n = 24
	}
	return time.Duration(n) * time.Hour
}

type DatabaseLayout struct {
	Pages     int64 `json:"pages"`
	FreePages int64 `json:"free_pages"`
	PageBytes int64 `json:"page_bytes"`
}

func (s *Store) DatabaseLayout(ctx context.Context) (DatabaseLayout, error) {
	var r DatabaseLayout
	err := s.db.QueryRowContext(ctx, "SELECT page_count,freelist_count,page_size FROM pragma_page_count(),pragma_freelist_count(),pragma_page_size()").Scan(&r.Pages, &r.FreePages, &r.PageBytes)
	return r, err
}
