package httpflux

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func BenchmarkStage13ProxyLoopback(b *testing.B) {
	for _, size := range []int{1024, 1 << 20} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			data := strings.Repeat("a", size)
			settings := fmt.Sprintf(`{"upstream_id":"origin","methods":["GET","POST"],"streaming":true,"max_request_bytes":%d,"max_response_bytes":%d,"request_idle_seconds":3,"response_idle_seconds":3,"max_duration_seconds":8}`, size, size)
			srv, client := streamingServer(b, settings, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "POST" {
					n, e := io.Copy(io.Discard, r.Body)
					if e != nil || n != int64(size) {
						w.WriteHeader(400)
						return
					}
				}
				w.Header().Set("Content-Length", fmt.Sprint(size))
				_, _ = io.WriteString(w, data)
			}))
			b.ReportAllocs()
			b.SetBytes(int64(size) * 2)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				resp, e := client.Post(srv.URL, "application/octet-stream", strings.NewReader(data))
				if e != nil {
					b.Fatal(e)
				}
				n, e := io.Copy(io.Discard, resp.Body)
				closeErr := resp.Body.Close()
				if e != nil || closeErr != nil || resp.StatusCode != 200 || n != int64(size) {
					b.Fatal(resp.StatusCode, n, e, closeErr)
				}
			}
		})
	}
}
