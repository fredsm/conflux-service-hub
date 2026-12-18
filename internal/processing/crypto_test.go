package processing

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestScopedCryptoDefinition(t *testing.T) {
	d := example()
	d.Steps = []Step{{ID: "encrypt", Operation: "encrypt", Crypto: &CryptoConfig{Algorithm: "aes-256-gcm", KeyRef: "vault://payload-key", KeyVersion: 1}}}
	raw, _ := json.Marshal(d)
	d, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Compile(d)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := NewEngine(1024)
	if _, err = e.Execute(context.Background(), p, Request, []byte("x")); !errors.Is(err, ErrDefinition) {
		t.Fatal(err)
	}
	uses := p.CryptoUses()
	uses[0].Config.KeyRef = "vault://other"
	if p.CryptoUses()[0].Config.KeyRef != "vault://payload-key" {
		t.Fatal("mutable capability")
	}
	if _, err = e.ExecuteScoped(context.Background(), p, Request, []byte("x"), func(_ context.Context, id string, data []byte, limit int) ([]byte, error) {
		if id != "encrypt" || string(data) != "x" || limit != 16 {
			t.Fatal("bad execution arguments")
		}
		return nil, ErrDependency
	}); !errors.Is(err, ErrDependency) {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Definition){
		func(d *Definition) { d.Steps[0].Crypto.KeyRef = "key" },
		func(d *Definition) { d.Steps[0].Crypto.KeyVersion = 0 },
		func(d *Definition) { d.Steps[0].Crypto.Algorithm = "aes-cbc" },
		func(d *Definition) { d.Steps[0].Operation = "identity" },
		func(d *Definition) { d.OutputFormat = Text },
	} {
		x, err := Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		mutate(&x)
		if _, err = Compile(x); err == nil {
			t.Fatal("invalid crypto definition accepted")
		}
	}
}
