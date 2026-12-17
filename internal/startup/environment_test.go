package startup

import (
	"flag"
	"os"
	"testing"
)

func TestEnvironmentAndFlagPrecedence(t *testing.T) {
	const key = "CONFLUX_TEST_STARTUP"
	t.Setenv(key, "environment")
	if got := Env(key, "default"); got != "environment" {
		t.Fatal(got)
	}
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	value := fs.String("database", Env(key, "default"), "")
	if err := fs.Parse([]string{"-database", "explicit"}); err != nil || *value != "explicit" {
		t.Fatal(*value, err)
	}
	t.Setenv(key, "")
	if got := Env(key, "default"); got != "" {
		t.Fatal(got)
	}
	if err := os.Unsetenv(key); err != nil {
		t.Fatal(err)
	}
	if got := Env(key, "default"); got != "default" {
		t.Fatal(got)
	}
}
