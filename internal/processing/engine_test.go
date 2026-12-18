package processing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

func example() Definition {
	return Definition{APIVersion: APIVersion, ID: "test-pipeline", Name: "Test",
		Directions: []Direction{Request, Direct}, InputFormat: Bytes, OutputFormat: Bytes,
		Limits: Limits{InputBytes: 16, IntermediateBytes: 16, OutputBytes: 16, DurationMillis: 1000},
		Steps:  []Step{{ID: "first", Operation: "identity"}, {ID: "second", Operation: "require-nonempty"}, {ID: "third", Operation: "limit-bytes", LimitBytes: 8}}}
}
func TestDecodeAndCompile(t *testing.T) {
	d := example()
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Compile(decoded)
	if err != nil {
		t.Fatal(err)
	}
	decoded.Steps[0].Operation = "unknown"
	decoded.Directions[0] = Response
	e, _ := NewEngine(64)
	input := []byte("hello")
	out, err := e.Execute(context.Background(), p, Request, input)
	if err != nil || !bytes.Equal(out, input) {
		t.Fatalf("result %q %v", out, err)
	}
	out[0] = 'X'
	if string(input) != "hello" {
		t.Fatal("input mutated")
	}
	for _, bad := range [][]byte{
		bytes.Replace(raw, []byte(`"id":"test-pipeline"`), []byte(`"id":"test-pipeline","id":"other"`), 1),
		bytes.Replace(raw, []byte(`"id":"test-pipeline"`), []byte(`"ID":"test-pipeline"`), 1),
		bytes.Replace(raw, []byte(`"operation":"identity"`), []byte(`"operation":"identity","secret_ref":"vault://key"`), 1),
		bytes.Replace(raw, []byte(`"operation":"identity"`), []byte(`"operation":null`), 1),
		append(append([]byte(nil), raw...), []byte("{}")...),
	} {
		if _, err = Decode(bad); err == nil {
			t.Fatalf("accepted invalid config %s", bad)
		}
	}
	if _, err = e.Execute(context.Background(), p, Response, input); !errors.Is(err, ErrDefinition) {
		t.Fatal(err)
	}
}
func TestLimitsCancellationAndConcurrency(t *testing.T) {
	p, err := Compile(example())
	if err != nil {
		t.Fatal(err)
	}
	e, _ := NewEngine(64)
	ctx := context.Background()
	if _, err = e.Execute(ctx, p, Request, make([]byte, 17)); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
	if _, err = e.Execute(ctx, p, Request, make([]byte, 9)); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
	if _, err = e.Execute(ctx, p, Request, nil); !errors.Is(err, ErrRejected) {
		t.Fatal(err)
	}
	small, _ := NewEngine(31)
	if _, err = small.Execute(ctx, p, Request, []byte("x")); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	if !e.reserve(64) {
		t.Fatal("reserve")
	}
	if _, err = e.Execute(ctx, p, Request, []byte("x")); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	e.release(64)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = e.Execute(canceled, p, Request, []byte("x")); !errors.Is(err, ErrCanceled) {
		t.Fatal(err)
	}
	expired, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	if _, err = e.Execute(expired, p, Request, []byte("x")); !errors.Is(err, ErrTimeout) {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				out, err := e.Execute(ctx, p, Request, []byte("x"))
				if err != nil && !errors.Is(err, ErrBusy) || err == nil && string(out) != "x" {
					t.Errorf("concurrent result %q %v", out, err)
				}
			}
		}()
	}
	wg.Wait()
	if e.ReservedBytes() != 0 {
		t.Fatal("reservation leaked")
	}
}
func TestDefinitionValidation(t *testing.T) {
	for _, mutate := range []func(*Definition){
		func(d *Definition) { d.Steps = append(d.Steps, d.Steps[0]) },
		func(d *Definition) { d.Steps[0].Operation = "pipeline" },
		func(d *Definition) { d.Limits.OutputBytes = MaxPayloadBytes + 1 },
		func(d *Definition) { d.Limits.DurationMillis = 0 },
		func(d *Definition) { d.OutputFormat = JSON },
		func(d *Definition) { d.Directions = append(d.Directions, Request) },
	} {
		d := example()
		mutate(&d)
		if _, err := Compile(d); err == nil {
			t.Fatal("accepted invalid definition")
		}
	}
	d := example()
	d.InputFormat = JSON
	d.OutputFormat = JSON
	p, err := Compile(d)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := NewEngine(64)
	if _, err = e.Execute(context.Background(), p, Request, []byte("{")); !errors.Is(err, ErrRejected) {
		t.Fatal(err)
	}
}

func TestTransportBudgetRelease(t *testing.T) {
	e, _ := NewEngine(64)
	release, err := e.ReserveIO(64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.ReserveIO(1); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	release()
	release()
	again, err := e.ReserveIO(64)
	if err != nil {
		t.Fatal(err)
	}
	again()
}
