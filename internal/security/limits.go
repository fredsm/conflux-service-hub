package security

import (
	"sync"
	"time"
)

// PasswordLimiter bounds both hashing concurrency (64 MiB per Argon2 call)
// and password attempts. The global bucket caps memory and key cardinality;
// callers must use the actual peer IP rather than forwarded headers.
type PasswordLimiter struct {
	mu sync.Mutex
	window time.Time
	global int
	keys map[string]int
	slots chan struct{}
}

func NewPasswordLimiter() *PasswordLimiter {
	return &PasswordLimiter{keys: make(map[string]int), slots:make(chan struct{},2)}
}

// Acquire charges both account and peer buckets. Successful authentications
// also count; restarting the process resets this transient throttle.
func (l *PasswordLimiter) Acquire(now time.Time, peer, account string) (func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.window.IsZero() || now.Sub(l.window) >= time.Minute {
		l.window=now
		l.global=0
		l.keys=make(map[string]int)
	}
	a,p:="account:"+account,"peer:"+peer
	if l.global>=120 || l.keys[a]>=8 || l.keys[p]>=30 {return nil,false}
	select {
	case l.slots<-struct{}{}:
		l.global++
		l.keys[a]++
		l.keys[p]++
		return func(){<-l.slots},true
	default:
		return nil,false
	}
}
