package processing

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
)

func hashDefinition() Definition {
	d := example()
	d.Limits = Limits{InputBytes: 256, IntermediateBytes: 256, OutputBytes: 256, DurationMillis: 1000}
	d.OutputFormat = Text
	d.Steps = []Step{{ID: "digest", Operation: "hash", Hash: &HashConfig{Algorithm: "sha256", Encoding: "hex"}}}
	return d
}

func TestHashStep(t *testing.T) {
	const expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	rawDigest, _ := hex.DecodeString(expected)
	engine, _ := NewEngine(4096)
	for _, v := range []struct {
		encoding string
		format   Format
		output   []byte
	}{
		{"hex", Text, []byte(expected)}, {"raw", Bytes, rawDigest},
		{"base64", Text, []byte(base64.StdEncoding.EncodeToString(rawDigest))},
	} {
		d := hashDefinition()
		d.Steps[0].Hash.Encoding = v.encoding
		d.OutputFormat = v.format
		raw, _ := json.Marshal(d)
		decoded, err := Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		p, err := Compile(decoded)
		if err != nil {
			t.Fatal(err)
		}
		decoded.Steps[0].Hash.Algorithm = "sha1"
		input := []byte("abc")
		out, err := engine.Execute(context.Background(), p, Request, input)
		if err != nil || !bytes.Equal(out, v.output) || string(input) != "abc" {
			t.Fatalf("%s: %v", v.encoding, err)
		}
		if p.OutputFormat() != v.format {
			t.Fatal("format")
		}
	}
	if engine.ReservedBytes() != 0 {
		t.Fatal("reservation leaked")
	}
}

func TestHashDefinitionAndLimits(t *testing.T) {
	for _, mutate := range []func(*Definition){
		func(d *Definition) { d.Steps[0].Hash.Algorithm = "md5" },
		func(d *Definition) { d.Steps[0].Hash.Algorithm = "hmac-sha256" },
		func(d *Definition) { d.Steps[0].Hash.Encoding = "unknown" },
		func(d *Definition) { d.Steps[0].Operation = "identity" },
		func(d *Definition) { d.Steps[0].Hash = nil },
		func(d *Definition) { d.Steps[0].LimitBytes = 1 },
		func(d *Definition) { d.OutputFormat = JSON },
		func(d *Definition) {
			d.InputFormat = JSON
			p := ""
			d.Steps[0].When = &Condition{Path: &p, Operator: "exists"}
		},
	} {
		d := hashDefinition()
		mutate(&d)
		if _, err := Compile(d); err == nil {
			t.Fatal("invalid definition accepted")
		}
	}
	raw, _ := json.Marshal(hashDefinition())
	for _, extra := range []string{`"key":"abc",`, `"secret_ref":"vault://key",`, `"algorithm":"sha512",`} {
		bad := bytes.Replace(raw, []byte(`"algorithm":`), []byte(extra+`"algorithm":`), 1)
		if _, err := Decode(bad); err == nil {
			t.Fatal("unexpected hash field accepted")
		}
	}
	for _, intermediate := range []int{32, 256} {
		d := hashDefinition()
		d.Limits.IntermediateBytes = intermediate
		d.Limits.OutputBytes = 32
		p, err := Compile(d)
		if err != nil {
			t.Fatal(err)
		}
		e, _ := NewEngine(4096)
		if _, err = e.Execute(context.Background(), p, Request, []byte("abc")); !errors.Is(err, ErrLimit) {
			t.Fatal(err)
		}
		if e.ReservedBytes() != 0 {
			t.Fatal("reservation leak")
		}
	}
}

func TestHashAfterFormConversion(t *testing.T) {
	d := hashDefinition()
	d.InputFormat = JSON
	d.Steps = append([]Step{{ID: "form", Operation: "convert", Conversion: &ConversionConfig{Encoding: "json-to-form"}}}, d.Steps...)
	p, err := Compile(d)
	if err != nil {
		t.Fatal(err)
	}
	if p.OutputMediaType() != "text/plain; charset=utf-8" {
		t.Fatal(p.OutputMediaType())
	}
}
