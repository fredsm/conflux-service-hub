//go:build linux

package workerproc

import (
	"context"
	"encoding/json"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/httpflux"
	"github.com/fredsm/conflux-service-hub/internal/processing"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/workeripc"
	"net"
	"net/http"
	"time"
)

type childHandler struct {
	instance *httpflux.Direct
	revision uint64
	limit    int64
}
type dispatchRuntime struct{ handlers map[string]childHandler }

func newDispatchRuntime(catalog *Runtime, p workeripc.Plan, executionAllowed bool) (*dispatchRuntime, error) {
	r := &dispatchRuntime{handlers: map[string]childHandler{}}
	if !executionAllowed {
		return r, nil
	}
	engine, e := processing.NewEngine(processing.DefaultMemoryBudget)
	if e != nil {
		return nil, e
	}
	for _, a := range p.Assignments {
		f, ok := catalog.Assignment(a.FluxID, a.Revision)
		if !ok {
			r.Close()
			return nil, workeripc.ErrDenied
		}
		var d flux.Definition
		if json.Unmarshal(f.Definition, &d) != nil {
			r.Close()
			return nil, workeripc.ErrProtocol
		}
		clear(f.Definition)
		settings, e := flux.WorkerStaticSettings(d)
		// Other candidate snapshots remain metadata-only. No fallback or factory
		// for proxy/CDN/pipelines can be reached from this worker.
		if e != nil || len(f.Pins) != 0 {
			continue
		}
		instance, e := httpflux.NewDirect(d.ID, runtime.PreparedDirect{Settings: settings}, engine)
		if e != nil {
			r.Close()
			return nil, e
		}
		if e = instance.Start(context.Background()); e != nil {
			r.Close()
			return nil, e
		}
		r.handlers[d.ID] = childHandler{instance, a.Revision, max(settings.MaxResponseBytes, 4096)}
	}
	return r, nil
}
func (r *dispatchRuntime) Close() {
	for _, h := range r.handlers {
		_ = h.instance.Stop(context.Background())
	}
	clear(r.handlers)
}
func (r *dispatchRuntime) Handle(ctx context.Context, q workeripc.DispatchRequest, conn net.Conn) (err error) {
	h, ok := r.handlers[q.Assignment.FluxID]
	if !ok || h.revision != q.Assignment.Revision {
		return workeripc.ErrDenied
	}
	route := connectivity.Route{FluxID: q.Assignment.FluxID, PathPrefix: q.Prefix, Action: q.Action}
	ctx, ok = runtime.BindWorkerHTTP(ctx, runtime.HTTPLease{FluxID: q.Assignment.FluxID, Revision: q.Assignment.Revision}, route, q.Path)
	if !ok || !route.MethodAllowed(q.Method) {
		return workeripc.ErrDenied
	}
	req, e := http.NewRequestWithContext(ctx, q.Method, q.Path, nil)
	if e != nil || req.URL.Path != q.Path || req.URL.RawQuery != "" || req.URL.RawPath != "" {
		return workeripc.ErrProtocol
	}
	if q.Range {
		req.Header.Set("Range", "present")
	}
	w := &dispatchWriter{conn: conn, request: q, header: make(http.Header), limit: h.limit}
	defer func() {
		if recover() != nil {
			err = workeripc.ErrUnavailable
		}
	}()
	h.instance.ServeHTTP(w, req)
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.err != nil {
		return w.err
	}
	return w.body.Finish()
}

type dispatchWriter struct {
	conn    net.Conn
	request workeripc.DispatchRequest
	header  http.Header
	status  int
	limit   int64
	body    *workeripc.ChunkWriter
	err     error
}

func (w *dispatchWriter) Header() http.Header { return w.header }
func (w *dispatchWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	headers := make(http.Header)
	for _, k := range []string{"Content-Type", "Content-Length", "Cache-Control", "X-Content-Type-Options"} {
		if v := w.header.Values(k); len(v) > 0 {
			headers[k] = append([]string(nil), v...)
		}
	}
	w.err = workeripc.WriteDispatchResponse(w.conn, workeripc.DispatchResponse{Version: workeripc.Version, Assignment: w.request.Assignment, Status: status, Header: headers})
	w.body = workeripc.NewChunkWriter(w.conn, w.limit)
}
func (w *dispatchWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.err != nil {
		return 0, w.err
	}
	if w.request.Method == "HEAD" {
		return len(p), nil
	}
	n, e := w.body.Write(p)
	w.err = e
	return n, e
}
func (w *dispatchWriter) FlushError() error {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.err
}
func (w *dispatchWriter) EnableFullDuplex() error            { return nil }
func (w *dispatchWriter) SetReadDeadline(t time.Time) error  { return w.conn.SetReadDeadline(t) }
func (w *dispatchWriter) SetWriteDeadline(t time.Time) error { return w.conn.SetWriteDeadline(t) }
