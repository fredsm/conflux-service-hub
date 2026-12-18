package core

import (
	"context"
	"encoding/json"
	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/processing"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestLifecycle(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "conflux.db")
	for i := 0; i < 2; i++ {
		a, err := Open(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.Store.Health(ctx); err != nil {
			t.Fatal(err)
		}
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDirectPipelineRevisionRestore(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "conflux.db")
	a, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	from, to := "/input", "/result"
	d := processing.Definition{APIVersion: processing.APIVersion, ID: "map-data", Name: "Map data", Directions: []processing.Direction{processing.Direct}, InputFormat: processing.JSON, OutputFormat: processing.JSON, Limits: processing.Limits{InputBytes: 1024, IntermediateBytes: 1024, OutputBytes: 1024, DurationMillis: 1000}, Steps: []processing.Step{{ID: "map", Operation: "json-map", Mapping: &processing.MappingConfig{Mode: "construct", Rules: []processing.MappingRule{{Action: "copy", From: &from, Path: &to}}}}}}
	draft, err := a.Store.SavePipelineDraft(ctx, d, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	published, err := a.Store.PublishPipeline(ctx, d.ID, draft.Token)
	if err != nil {
		t.Fatal(err)
	}
	f := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "local-transform", Name: "Local transform", Type: flux.TransformType, Runtime: flux.Embedded, Enabled: true, RequestPipeline: d.ID, RequestPipelineRevision: published.Revision, Settings: json.RawMessage(`{"mode":"process","methods":["POST"]}`)}
	r, err := a.Orchestrator.Apply(ctx, f, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Publish a different revision without changing the consuming Flux.
	other := "/new"
	d.Steps[0].Mapping.Rules[0].Path = &other
	draft, err = a.Store.SavePipelineDraft(ctx, d, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.Store.PublishPipeline(ctx, d.ID, draft.Token); err != nil {
		t.Fatal(err)
	}
	if err = a.Close(); err != nil {
		t.Fatal(err)
	}
	a, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	req := httptest.NewRequest("POST", "/invoke", strings.NewReader(`{"input":4}`))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(runtime.WithAdmittedRoute(req.Context(), connectivity.Route{FluxID: f.ID, PathPrefix: "/invoke", Action: "invoke"}))
	w := httptest.NewRecorder()
	if !a.Orchestrator.DispatchHTTP(f.ID, r.Revision, w, req) || w.Code != 200 || w.Body.String() != `{"result":4}` {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
