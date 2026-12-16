package security

import "testing"

func TestPasswordHash(t *testing.T) {
	p:=[]byte("a unique test password")
	a,e:=HashPassword(p);if e!=nil{t.Fatal(e)}
	b,e:=HashPassword(p);if e!=nil{t.Fatal(e)}
	if a==b||!VerifyPassword(p,a)||VerifyPassword([]byte("incorrect password"),a){t.Fatal("hash verification failed")}
	if VerifyPassword(p,"$argon2id$v=19$m=999999999,t=3,p=2$bad$bad"){t.Fatal("accepted unbounded parameters")}
	if _,e=HashPassword([]byte("short"));e==nil{t.Fatal("accepted short password")}
}
