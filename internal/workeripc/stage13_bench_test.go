package workeripc

import (
	"bytes"
	"io"
	"testing"
)

func BenchmarkStage13WorkerFraming(b *testing.B) {
	payload := make([]byte, 256<<10)
	var wire bytes.Buffer
	wire.Grow(len(payload) + 1024)
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		wire.Reset()
		w := NewChunkWriter(&wire, int64(len(payload)))
		if n, e := w.Write(payload); e != nil || n != len(payload) {
			b.Fatal(n, e)
		}
		if e := w.Finish(); e != nil {
			b.Fatal(e)
		}
		n, e := io.Copy(io.Discard, NewChunkReader(&wire, int64(len(payload))))
		if e != nil || n != int64(len(payload)) {
			b.Fatal(n, e)
		}
	}
}
