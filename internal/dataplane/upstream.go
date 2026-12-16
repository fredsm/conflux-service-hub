package dataplane

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

// DoUpstream is the scoped outbound runtime entry point for future Flux
// adapters. A fresh validated snapshot includes actual process management
// and readiness binds. Callers cannot select a different origin. A snapshot
// is not retained between requests; the body is streamed to the caller.
// The route's request context owns cancellation and the caller owns Close.
func(m *Manager) DoUpstream(ctx context.Context,id string,r *http.Request)(*http.Response,error){
	m.upstream.attempts.Add(1)
	if r==nil{m.upstream.configRejected.Add(1);return nil,connectivity.ErrInvalid}
	m.mu.Lock();closed:=m.closed;m.mu.Unlock()
	if closed{m.upstream.configRejected.Add(1);if r.Body!=nil{r.Body.Close()};return nil,connectivity.ErrConflict}
	client,err:=m.vault.BuildUpstreamClient(ctx,id,m.protected,time.Now())
	if err!=nil{m.upstream.configRejected.Add(1);if r.Body!=nil{r.Body.Close()};return nil,err}
	resp,err:=client.Do(r.WithContext(ctx))
	if err!=nil{m.upstream.transportFailed.Add(1);client.CloseIdleConnections();return nil,err}
	m.upstream.responsesOpened.Add(1)
	resp.Body=&upstreamBody{ReadCloser:resp.Body,closeIdle:client.CloseIdleConnections}
	return resp,nil
}
type upstreamBody struct{io.ReadCloser;closeIdle func()}
func(b *upstreamBody) Close()error{err:=b.ReadCloser.Close();b.closeIdle();return err}


// UpstreamStatus checks stored configuration only, using the same actual
// management/probe protection supplied to the outbound runtime.
func(m *Manager) UpstreamStatus(ctx context.Context,id string,now time.Time)(store.UpstreamStatus,error){
	return m.vault.UpstreamTransportStatus(ctx,id,m.protected,now)
}
