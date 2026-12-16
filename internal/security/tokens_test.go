package security

import (
	"bytes"
	"testing"
	"time"
)

func TestSessionTokensAndLimits(t *testing.T){
	a,e:=RandomToken();if e!=nil{t.Fatal(e)}
	b,e:=RandomToken();if e!=nil{t.Fatal(e)}
	ah,ok:=TokenHash(a);if !ok||len(ah)!=32{t.Fatal("bad token")}
	bh,ok:=TokenHash(b);if !ok||bytes.Equal(ah,bh){t.Fatal("nonunique token")}
	if _,ok=TokenHash("invalid");ok{t.Fatal("invalid token accepted")}
	if !ValidCSRF(a,CSRFToken(a))||ValidCSRF(a,CSRFToken(b)){t.Fatal("CSRF binding failed")}
	l:=NewPasswordLimiter();now:=time.Unix(100,0)
	for i:=0;i<8;i++{done,ok:=l.Acquire(now,"peer","account");if !ok{t.Fatal("early rate limit")};done()}
	if _,ok:=l.Acquire(now,"other-peer","account");ok{t.Fatal("account throttle bypass")}
	done,ok:=l.Acquire(now.Add(time.Minute),"peer","account");if !ok{t.Fatal("throttle did not expire")};defer done()
}
