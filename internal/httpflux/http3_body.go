package httpflux

import (
	"context"
	"io"
	"net/http"
)

// HTTP/3 Content-Length is not a framing delimiter. Verify the actual FIN
// (and the Core trailer guard) before accepting the last declared bytes.
// This is particularly important for storage commits and transports that
// stop reading exactly at Content-Length. No buffering beyond one byte.
type http3FixedReader struct {
	reader    io.Reader
	remaining int64
	done      bool
}

func (b *http3FixedReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if b.done {
		return 0, io.EOF
	}
	if b.remaining == 0 {
		if !http3EOF(b.reader) {
			return 0, io.ErrUnexpectedEOF
		}
		b.done = true
		return 0, io.EOF
	}
	n, e := b.reader.Read(p[:int(min(int64(len(p)), b.remaining))])
	b.remaining -= int64(n)
	if e != nil && e != io.EOF {
		return 0, e
	}
	if b.remaining != 0 {
		if e == io.EOF {
			return 0, io.ErrUnexpectedEOF
		}
		return n, nil
	}
	if e != io.EOF && !http3EOF(b.reader) {
		return 0, io.ErrUnexpectedEOF
	}
	b.done = true
	return n, io.EOF
}

func http3EOF(rd io.Reader) bool {
	if rd == nil {
		return true
	}
	var probe [1]byte
	n, e := io.ReadFull(rd, probe[:])
	return n == 0 && e == io.EOF
}

// File APIs require fixed-length bodies. An omitted HTTP/3 length is only
// equivalent to a conventional empty body if EOF is independently proven.
// The reader is already protected by the adapter's idle and total deadlines.
func http3FileReader(r *http.Request, rd io.Reader) (io.Reader, bool) {
	if r.ProtoMajor != 3 {
		return rd, true
	}
	if r.ContentLength <= 0 {
		if !http3EOF(rd) || r.Context().Err() != nil || len(r.Trailer) != 0 {
			return nil, false
		}
		r.ContentLength = 0
		return http.NoBody, true
	}
	return &http3FixedReader{reader: rd, remaining: r.ContentLength}, true
}

func markRequestClose(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor != 3 {
		w.Header().Set("Connection", "close")
	}
}

func abortHTTP3Read(r *http.Request) {
	if r.ProtoMajor == 3 && r.Body != nil {
		_ = r.Body.Close()
	}
}

func confirmStaticHTTP3(w http.ResponseWriter, r *http.Request, ctx context.Context) bool {
	if r.ProtoMajor != 3 {
		return r.ContentLength == 0 && len(r.TransferEncoding) == 0
	}
	if r.ContentLength > 0 || len(r.TransferEncoding) != 0 {
		return false
	}
	return cdnConfirmHTTP3Empty(w, r.WithContext(ctx), 2)
}
