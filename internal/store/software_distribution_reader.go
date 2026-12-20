package store

import (
	"context"
	"github.com/fredsm/conflux-service-hub/internal/software"
	"io"
	"os"
	"sync"
	"time"
)

type ArtifactDownload struct {
	Artifact    software.ArtifactRecord
	file        *os.File
	manager     *AcquisitionManager
	ctx         context.Context
	publication software.Publication
	authorize   func() error
	once        sync.Once
	sinceCheck  int64
	checkedAt   time.Time
}

func (m *AcquisitionManager) OpenDownload(ctx context.Context, id string, authorize func() error) (*ArtifactDownload, error) {
	m.mu.Lock()
	if m.closed || m.dirty || m.readers >= 4 {
		m.mu.Unlock()
		return nil, software.ErrBusy
	}
	m.readers++
	m.wg.Add(1)
	m.mu.Unlock()
	d := &ArtifactDownload{manager: m, ctx: ctx, authorize: authorize}
	var e error
	defer func() {
		if e != nil {
			d.Close()
		}
	}()
	if authorize == nil {
		e = ErrDenied
		return nil, e
	}
	if e = authorize(); e != nil {
		return nil, e
	}
	d.publication, e = m.s.Publication(ctx, id)
	if e != nil {
		return nil, e
	}
	d.Artifact, e = m.s.distributionArtifact(ctx, d.publication, time.Now())
	if e != nil {
		return nil, e
	}
	d.file, e = m.repo.OpenObject(ctx, d.Artifact.Digest, d.Artifact.Size)
	if e != nil {
		return nil, e
	}
	if e = d.Guard(); e != nil {
		return nil, e
	}
	return d, nil
}
func (d *ArtifactDownload) Guard() error {
	if e := d.ctx.Err(); e != nil {
		return e
	}
	d.manager.mu.Lock()
	closed := d.manager.closed || d.manager.dirty
	d.manager.mu.Unlock()
	if closed {
		return software.ErrBusy
	}
	if e := d.authorize(); e != nil {
		return e
	}
	_, e := d.manager.s.distributionArtifact(d.ctx, d.publication, time.Now())
	if e == nil {
		d.sinceCheck = 0
		d.checkedAt = time.Now()
	}
	return e
}
func (d *ArtifactDownload) Read(p []byte) (int, error) {
	if e := d.ctx.Err(); e != nil {
		return 0, e
	}
	if d.sinceCheck == 0 || d.sinceCheck >= 1<<20 || time.Since(d.checkedAt) >= time.Second {
		if e := d.Guard(); e != nil {
			return 0, e
		}
	}
	if len(p) > 64<<10 {
		p = p[:64<<10]
	}
	n, e := d.file.Read(p)
	d.sinceCheck += int64(n)
	if e == nil && n == 0 {
		return 0, io.EOF
	}
	return n, e
}
func (d *ArtifactDownload) Seek(offset int64, whence int) (int64, error) {
	return d.file.Seek(offset, whence)
}
func (d *ArtifactDownload) Close() {
	d.once.Do(func() {
		if d.file != nil {
			d.file.Close()
		}
		d.manager.mu.Lock()
		d.manager.readers--
		d.manager.mu.Unlock()
		d.manager.wg.Done()
	})
}
