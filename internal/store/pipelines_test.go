package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/processing"
)

func examplePipeline() processing.Definition {
	return processing.Definition{APIVersion: processing.APIVersion, ID: "normalize", Name: "Normalize",
		Directions: []processing.Direction{processing.Request}, InputFormat: processing.Bytes, OutputFormat: processing.Bytes,
		Limits: processing.Limits{InputBytes: 16, IntermediateBytes: 16, OutputBytes: 16, DurationMillis: 1000},
		Steps:  []processing.Step{{ID: "check", Operation: "limit-bytes", LimitBytes: 8}}}
}
func TestPipelineRegistryAndPinnedReferences(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	d := examplePipeline()
	draft, err := s.SavePipelineDraft(ctx, d, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.SavePipelineDraft(ctx, d, 0, ""); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if _, err = s.PublishPipeline(ctx, d.ID, "stale"); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	r1, err := s.PublishPipeline(ctx, d.ID, draft.Token)
	if err != nil || r1.Revision != 1 {
		t.Fatalf("%+v %v", r1, err)
	}
	def := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "test", Name: "Test", Type: "transform", Runtime: flux.Embedded, RequestPipeline: d.ID, RequestPipelineRevision: 1}
	if _, err = s.SaveFlux(ctx, def, 0); err != nil {
		t.Fatal(err)
	}
	if err = s.SaveDraft(ctx, def, 1); err != nil {
		t.Fatal(err)
	}
	bad := def
	bad.RequestPipelineRevision = 9
	if _, err = s.SaveFlux(ctx, bad, 1); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	bad = def
	bad.RequestPipeline = ""
	bad.RequestPipelineRevision = 0
	bad.ResponsePipeline = d.ID
	bad.ResponsePipelineRevision = 1
	if _, err = s.SaveFlux(ctx, bad, 1); !errors.Is(err, processing.ErrDefinition) {
		t.Fatal(err)
	}
	consumers, err := s.PipelineConsumers(ctx, d.ID, 1, 100)
	if err != nil || len(consumers) != 3 {
		t.Fatalf("%+v %v", consumers, err)
	}
	d.Steps[0].LimitBytes = 4
	draft, err = s.SavePipelineDraft(ctx, d, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.SavePipelineDraft(ctx, d, 0, draft.Token); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	r2, err := s.PublishPipeline(ctx, d.ID, draft.Token)
	if err != nil || r2.Revision != 2 {
		t.Fatalf("%+v %v", r2, err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	old, err := s.CompilePipeline(ctx, d.ID, 1, processing.Request)
	if err != nil {
		t.Fatal(err)
	}
	newer, err := s.CompilePipeline(ctx, d.ID, 2, processing.Request)
	if err != nil {
		t.Fatal(err)
	}
	engine, _ := processing.NewEngine(64)
	if _, err = engine.Execute(ctx, old, processing.Request, []byte("123456")); err != nil {
		t.Fatal(err)
	}
	if _, err = engine.Execute(ctx, newer, processing.Request, []byte("123456")); !errors.Is(err, processing.ErrLimit) {
		t.Fatal(err)
	}
	current, err := s.Flux(ctx, def.ID)
	if err != nil || current.Definition.RequestPipelineRevision != 1 {
		t.Fatalf("%+v %v", current, err)
	}
	history, err := s.PipelineHistory(ctx, d.ID, 0, 100)
	if err != nil || len(history) != 2 || history[0].Revision != 1 || history[1].Revision != 2 {
		t.Fatalf("%+v %v", history, err)
	}
	list, err := s.ListPipelines(ctx, "", 100)
	if err != nil || len(list) != 1 || list[0].Revision != 2 {
		t.Fatalf("%+v %v", list, err)
	}
}
func TestSchema11PipelineMigration(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	legacy := Resource{ID: "old-pipeline", Kind: "pipeline", Name: "Legacy", Settings: []byte(`{"opaque":"retained"}`)}
	if err = s.PutResource(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	d := flux.Definition{APIVersion: "conflux/v1alpha1", ID: "legacy", Name: "Legacy", Type: "transform", Runtime: flux.Embedded, RequestPipeline: legacy.ID}
	if _, err = s.SaveFlux(ctx, d, 0); err != nil {
		t.Fatal(err)
	}
	dropSchema17ForTest(t,s)
	if _, err = s.db.Exec("DROP TABLE worker_group_revisions; DROP TABLE worker_groups; DROP TABLE webdav_locks; DROP TABLE webdav_properties; DROP TABLE client_ssh_keys; DROP TABLE file_mutation_journal; DROP TABLE file_transfer_reservations; DROP TABLE file_client_quota_usage; DROP TABLE file_quota_usage; DROP TABLE file_upload_sessions; DROP TABLE payload_crypto_grants; DROP TABLE payload_crypto_usage; DROP TABLE pipeline_drafts; DROP TABLE pipeline_revisions; DROP TABLE pipeline_heads; DROP TABLE IF EXISTS certificate_csr_issuances; DROP TABLE IF EXISTS certificate_issuances; DROP TABLE IF EXISTS client_policy_assignments; DROP TABLE IF EXISTS policy_library; DELETE FROM schema_migrations WHERE version>=27; DELETE FROM schema_migrations WHERE version>=12; PRAGMA user_version=11"); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.Health(ctx); err != nil {
		t.Fatal(err)
	}
	if r, err := s.Resource(ctx, legacy.ID); err != nil || string(r.Settings) != string(legacy.Settings) {
		t.Fatalf("%+v %v", r, err)
	}
	if r, err := s.Flux(ctx, d.ID); err != nil || r.Definition.RequestPipeline != legacy.ID || r.Definition.RequestPipelineRevision != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	if list, err := s.ListPipelines(ctx, "", 100); err != nil || len(list) != 0 {
		t.Fatalf("%+v %v", list, err)
	}
	if _, err = s.CompilePipeline(ctx, legacy.ID, 1, processing.Request); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestStructuredPipelineRevisionRoundTrip(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	d := examplePipeline()
	d.InputFormat, d.OutputFormat = processing.JSON, processing.JSON
	p := "/mapped"
	d.Steps = []processing.Step{{ID: "map", Operation: "json-map", Mapping: &processing.MappingConfig{Mode: "construct", Rules: []processing.MappingRule{{Action: "set", Path: &p, Value: []byte(`null`)}}}}}
	draft, err := s.SavePipelineDraft(ctx, d, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.PublishPipeline(ctx, d.ID, draft.Token)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := s.CompilePipeline(ctx, d.ID, r.Revision, processing.Request)
	if err != nil {
		t.Fatal(err)
	}
	engine, _ := processing.NewEngine(processing.DefaultMemoryBudget)
	got, err := engine.Execute(ctx, plan, processing.Request, []byte("{}"))
	if err != nil || string(got) != `{"mapped":null}` {
		t.Fatalf("mapped output: %s %v", got, err)
	}
}
