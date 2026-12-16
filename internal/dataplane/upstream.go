package dataplane

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

// DoUpstream is the scoped outbound runtime entry point for future Flux
// adapters. A fresh validated snapshot includes actual process management
// and readiness binds. Callers cannot select a different origin. A snapshot
// is not retained between requests; the body is streamed to the caller.
// The route's request context owns cancellation and the caller owns Close.
func(m *Manager) DoUpstream(ctx context.Context,id string,r *http.Request)(*http.Response,error){
	if r==nil{return nil,connectivity.ErrInvalid}
	m.mu.Lock();closed:=m.closed;m.mu.Unlock()
	if closed{if r.Body!=nil{r.Body.Close()};return nil,connectivity.ErrConflict}
	client,err:=m.vault.BuildUpstreamClient(ctx,id,m.protected,time.Now())
	if err!=nil{if r.Body!=nil{r.Body.Close()};return nil,err}
	resp,err:=client.Do(r.WithContext(ctx))
	if err!=nil{client.CloseIdleConnections();return nil,err}
	resp.Body=&upstreamBody{ReadCloser:resp.Body,closeIdle:client.CloseIdleConnections}
	return resp,nil
}
type upstreamBody struct{io.ReadCloser;closeIdle func()}
func(b *upstreamBody) Close()error{err:=b.ReadCloser.Close();b.closeIdle();return err}
