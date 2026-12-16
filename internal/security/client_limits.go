package security

import (
	"sync"
	"time"
)

// MachineLimiter is separate from password hashing limits. The fixed minute
// global cap also bounds memory used for peer counters. Future data listeners
// may choose a per-service limiter instead of this management-only budget.
type MachineLimiter struct{
	mu sync.Mutex
	start time.Time
	global int
	peers map[string]int
}
func NewMachineLimiter()*MachineLimiter{return &MachineLimiter{peers:map[string]int{}}}
func(l *MachineLimiter)Allow(now time.Time,peer string)bool{
	l.mu.Lock();defer l.mu.Unlock()
	if l.start.IsZero()||now.Sub(l.start)>=time.Minute{l.start=now;l.global=0;l.peers=map[string]int{}}
	if l.global>=600||l.peers[peer]>=120{return false}
	l.global++;l.peers[peer]++
	return true
}
