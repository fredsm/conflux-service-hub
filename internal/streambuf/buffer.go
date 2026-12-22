// Package streambuf provides bounded, scrubbed scratch storage for streaming.
// Only idle buffers are cached; active allocations remain governed by callers'
// existing per-Flux/session capacity and byte limits.
package streambuf

const Size = 32 << 10
const maxIdle = 16

// A channel provides a hard 512 KiB idle cap unlike sync.Pool. Never block
// traffic waiting for a buffer and never retain a caller-owned allocation
// larger than Size. The channel is process-local, shared across protocols.
var idle = make(chan *[Size]byte, maxIdle)

func Acquire() *[Size]byte {
	select {
	case b := <-idle:
		return b
	default:
		return new([Size]byte)
	}
}

// Release transfers exclusive ownership back to the pool. Call once, only
// after all synchronous readers/writers have finished. Scrub even if full.
func Release(b *[Size]byte) {
	if b == nil {
		return
	}
	clear(b[:])
	select {
	case idle <- b:
	default:
	}
}
