package core

import (
	"context"
	"encoding/json"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func BenchmarkStage13Core(b *testing.B) {
	ctx := context.Background()
	a, err := Open(ctx, filepath.Join(b.TempDir(), "conflux.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer func() {
		if e := a.Close(); e != nil {
			b.Error(e)
		}
	}()
	f := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "benchmark", Name: "Benchmark", Type: flux.DirectHandlerType, Runtime: flux.Embedded, Enabled: true, Settings: json.RawMessage(`{"mode":"static","methods":["GET","HEAD"],"static_format":"json","static_body":"{\"ok\":true}"}`)}
	r, err := a.Orchestrator.Apply(ctx, f, 0)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("Health", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := a.Health(ctx); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("EmbeddedDirect", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			req := httptest.NewRequest("GET", "/invoke", nil)
			req = req.WithContext(runtime.WithAdmittedRoute(req.Context(), connectivity.Route{FluxID: f.ID, PathPrefix: "/invoke", Action: "invoke"}))
			w := httptest.NewRecorder()
			if !a.Orchestrator.DispatchHTTP(f.ID, r.Revision, w, req) || w.Code != 200 || w.Body.String() != `{"ok":true}` {
				b.Fatal(w.Code, w.Body.String())
			}
		}
	})
}
