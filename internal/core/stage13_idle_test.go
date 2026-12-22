package core

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Opt-in only: no runtime instrumentation or externally accessible listener.
func TestStage13IdleSample(t *testing.T) {
	if os.Getenv("CONFLUX_BENCH_IDLE") != "1" {
		t.Skip("opt-in idle sample")
	}
	a, e := Open(context.Background(), filepath.Join(t.TempDir(), "conflux.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if e := a.Close(); e != nil {
			t.Error(e)
		}
	}()
	runtime.GC()
	sample := func() map[string]uint64 {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		values := map[string]uint64{"heap_alloc_bytes": m.HeapAlloc, "heap_sys_bytes": m.HeapSys, "runtime_sys_bytes": m.Sys, "total_alloc_bytes": m.TotalAlloc, "goroutines": uint64(runtime.NumGoroutine()), "gc_cycles": uint64(m.NumGC)}
		if runtime.GOOS == "linux" {
			stat, err := os.ReadFile("/proc/self/stat")
			if err != nil {
				t.Fatal(err)
			}
			fields := strings.Fields(string(stat)[strings.LastIndex(string(stat), ")")+1:])
			if len(fields) < 13 {
				t.Fatal("invalid process stat")
			}
			user, e := strconv.ParseUint(fields[11], 10, 64)
			if e != nil {
				t.Fatal(e)
			}
			system, e := strconv.ParseUint(fields[12], 10, 64)
			if e != nil {
				t.Fatal(e)
			}
			values["process_cpu_ticks"] = user + system
			status, e := os.ReadFile("/proc/self/status")
			if e != nil {
				t.Fatal(e)
			}
			for _, line := range strings.Split(string(status), "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 2 && (fields[0] == "VmRSS:" || fields[0] == "Threads:") {
					n, e := strconv.ParseUint(fields[1], 10, 64)
					if e != nil {
						t.Fatal(e)
					}
					if fields[0] == "VmRSS:" {
						values["process_rss_bytes"] = n * 1024
					} else {
						values["process_threads"] = n
					}
				}
			}
		}
		return values
	}
	before := sample()
	start := time.Now()
	time.Sleep(5 * time.Second)
	after := sample()
	out, e := json.Marshal(map[string]any{"interval_seconds": time.Since(start).Seconds(), "before": before, "after": after})
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("STAGE13_IDLE %s", out)
}
