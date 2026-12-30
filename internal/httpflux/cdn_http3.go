package httpflux

import (
	"io"
	"net/http"
	"time"
)

const cdnHTTP3EmptyTimeout = 2 * time.Second

// TCP retains its existing strict bodyless policy. A QUIC stream with
// omitted or zero length is not necessarily empty until FIN is observed.
func cdnBodyShape(r *http.Request) bool {
	if !validFraming(r) || len(r.TransferEncoding) != 0 {
		return false
	}
	if r.ProtoMajor != 3 {
		return r.ContentLength == 0 && (r.Body == nil || r.Body == http.NoBody)
	}
	return r.ContentLength == 0 || r.ContentLength == -1
}

func cdnConfirmHTTP3Empty(w http.ResponseWriter, r *http.Request, maxDurationSeconds int) bool {
	if r.Body != nil && r.Body != http.NoBody {
		deadline := time.Now().Add(min(cdnHTTP3EmptyTimeout, time.Duration(maxDurationSeconds)*time.Second))
		if end, ok := r.Context().Deadline(); ok && end.Before(deadline) {
			deadline = end
		}
		if http.NewResponseController(w).SetReadDeadline(deadline) != nil {
			return false
		}
		var b [1]byte
		n, err := io.ReadFull(r.Body, b[:])
		if n != 0 || err != io.EOF || len(r.Trailer) != 0 || r.Context().Err() != nil {
			return false
		}
	}
	if len(r.Trailer) != 0 || r.Context().Err() != nil {
		return false
	}
	// EOF was checked through the Core trailer guard. The request now has
	// the same bodyless representation as a conventional GET/HEAD.
	if r.Body != nil {
		_ = r.Body.Close()
	}
	r.Body = http.NoBody
	r.ContentLength = 0
	return true
}

func rejectCDNBody(w http.ResponseWriter, r *http.Request, rc *http.ResponseController, reject func(int, string)) {
	// For TCP preserve the existing close/no-drain semantics. HTTP/3
	// forbids Connection headers and only the offending stream is reset.
	if r.ProtoMajor != 3 {
		_ = rc.EnableFullDuplex()
		w.Header().Set("Connection", "close")
	}
	_ = rc.SetReadDeadline(time.Now())
	reject(400, "unexpected_request_body")
	_ = rc.Flush()
	if r.ProtoMajor == 3 && r.Body != nil {
		_ = r.Body.Close()
	}
}
