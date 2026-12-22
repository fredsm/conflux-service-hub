package httpflux

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/processing"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/streambuf"
)

func (p *Proxy) hasPipelines() bool { return p.pipelines.Request != nil || p.pipelines.Response != nil }
func pipelineMedia(h http.Header, f processing.Format) bool {
	enc := h.Values("Content-Encoding")
	if len(enc) > 1 || len(enc) == 1 && !strings.EqualFold(strings.TrimSpace(enc[0]), "identity") {
		return false
	}
	vals := h.Values("Content-Type")
	if len(vals) > 1 {
		return false
	}
	if f == processing.Bytes {
		return true
	}
	if len(vals) != 1 {
		return false
	}
	med, params, err := mime.ParseMediaType(vals[0])
	if err != nil {
		return false
	}
	if charset := params["charset"]; charset != "" && !strings.EqualFold(charset, "utf-8") {
		return false
	}
	if f == processing.JSON {
		return med == "application/json" || strings.HasPrefix(med, "application/") && strings.HasSuffix(med, "+json")
	}
	return f == processing.Text && (strings.HasPrefix(med, "text/") || med == "application/x-www-form-urlencoded")
}
func clearRepresentation(h http.Header) {
	for _, name := range []string{"Content-Length", "Content-Encoding", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest", "Content-Range", "Accept-Ranges", "ETag", "Last-Modified", "Content-Disposition", "Content-Language", "Content-Type"} {
		h.Del(name)
	}
}
func pipelineError(err error, response bool) (int, string) {
	if errors.Is(err, processing.ErrDependency) {
		return 503, "processing_dependency_unavailable"
	}
	if errors.Is(err, processing.ErrBusy) {
		return 429, "flux_busy"
	}
	if errors.Is(err, processing.ErrTimeout) {
		if response {
			return 504, "upstream_timeout"
		}
		return 408, "request_timeout"
	}
	if errors.Is(err, processing.ErrLimit) {
		if response {
			return 502, "upstream_response_too_large"
		}
		return 413, "request_too_large"
	}
	if response {
		return 502, "response_processing_failed"
	}
	return 400, "request_processing_failed"
}
func planInputCap(n int64, p *processing.Plan) int64 {
	if p == nil {
		return n
	}
	return min(n, int64(p.InputLimit()))
}
func ioReservation(req, resp int64, p runtime.PreparedPipelines) int {
	// Two buffer capacities for read growth plus allocated pipeline results.
	// Non-pipeline response passthrough remains streamed in bounded chunks.
	n := 2 * req
	if p.Request != nil {
		n += int64(p.Request.OutputLimit())
	}
	if p.Response != nil {
		n += 2*resp + int64(p.Response.OutputLimit())
	}
	return int(n)
}

// collectResponse completes the bounded read before any transformed response
// header or byte is committed. Use the existing idle cancellation mechanism.
func collectResponse(ctx context.Context, cancel context.CancelCauseFunc, r io.Reader, limit, expected int64, idle time.Duration) ([]byte, error) {
	var out bytes.Buffer
	scratch := streambuf.Acquire()
	defer streambuf.Release(scratch)
	buf := scratch[:]
	var watch responseReadWatch
	empty := 0
	for {
		remain := limit - int64(out.Len())
		if expected >= 0 {
			remain = min(remain, expected-int64(out.Len()))
		}
		n, err := watch.read(ctx, cancel, r, buf[:int(min(int64(len(buf)), remain+1))], idle)
		if int64(n) > remain {
			clear(out.Bytes())
			return nil, errResponseLimit
		}
		if n > 0 {
			out.Write(buf[:n])
			empty = 0
		} else if err == nil {
			empty++
			if empty >= 100 {
				clear(out.Bytes())
				return nil, io.ErrNoProgress
			}
		}
		if err == io.EOF {
			if expected >= 0 && int64(out.Len()) != expected {
				clear(out.Bytes())
				return nil, io.ErrUnexpectedEOF
			}
			return out.Bytes(), nil
		}
		if err != nil {
			clear(out.Bytes())
			return nil, err
		}
	}
}
func processingResponseReadError(err error, ctx context.Context) (int, string) {
	if errors.Is(err, errResponseLimit) {
		return 502, "upstream_response_too_large"
	}
	if errors.Is(context.Cause(ctx), errResponseIdle) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return 504, "upstream_timeout"
	}
	return 502, "invalid_upstream_response"
}
