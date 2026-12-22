package streambuf

import (
	"sync"
	"testing"
)

func TestBoundedAndScrubbed(t *testing.T) {
	all := make([]*[Size]byte, maxIdle+4)
	for i := range all {
		all[i] = Acquire()
		for j := 0; j < i; j++ {
			if all[i] == all[j] {
				t.Fatal("shared active buffer")
			}
		}
		for j := range all[i] {
			all[i][j] = 0xff
		}
	}
	for _, b := range all {
		Release(b)
	}
	if len(idle) != maxIdle {
		t.Fatal("idle capacity", len(idle))
	}
	for i := range all {
		all[i] = Acquire()
		for _, v := range all[i] {
			if v != 0 {
				t.Fatal("retained payload")
			}
		}
	}
	for _, b := range all {
		Release(b)
	}
}

func TestConcurrentExclusiveUse(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(value byte) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				b := Acquire()
				if b[0] != 0 {
					t.Error("dirty buffer")
				}
				b[0] = value
				if b[0] != value {
					t.Error("shared buffer")
				}
				Release(b)
			}
		}(byte(i + 1))
	}
	wg.Wait()
	if len(idle) > maxIdle {
		t.Fatal("idle cap")
	}
}
