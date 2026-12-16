package vault
import("bytes";"errors";"testing")
func TestAuthenticatedSecret(t *testing.T){
 key:=bytes.Repeat([]byte{1},32);raw:=[]byte(`"hello"`)
 n,c,e:=Seal(key,"secret","password",1,1,raw);if e!=nil{t.Fatal(e)}
 n2,_,e:=Seal(key,"secret","password",1,1,raw);if e!=nil||bytes.Equal(n,n2){t.Fatal("nonce reuse")}
 b,e:=Open(key,"secret","password",1,1,n,c);if e!=nil||!bytes.Equal(b,raw){t.Fatal("round trip")}
 for _,test:=range []struct{id,kind string;v,k int64}{{"other","password",1,1},{"secret","api-key",1,1},{"secret","password",2,1},{"secret","password",1,2}}{if _,e=Open(key,test.id,test.kind,test.v,test.k,n,c);!errors.Is(e,ErrCiphertext){t.Fatal("AAD tampering accepted")}}
 c[0]^=1;if _,e=Open(key,"secret","password",1,1,n,c);!errors.Is(e,ErrCiphertext){t.Fatal("tampering accepted")}
}
