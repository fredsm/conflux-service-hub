package store

import "testing"

func TestStage13DiskPressure(t *testing.T) {
	total := int64(10 << 30)
	d, ok := diskPressure(total, 100<<20)
	if !ok || !d.Low || d.ReserveBytes != total/20 {
		t.Fatal(d, ok)
	}
	d, ok = diskPressure(total, 2<<30)
	if !ok || d.Low {
		t.Fatal(d, ok)
	}
	if _, ok = diskPressure(total, total+1); ok {
		t.Fatal("invalid capacity")
	}
}
