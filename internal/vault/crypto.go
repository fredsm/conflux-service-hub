// Package vault provides the cryptographic primitives, key files and typed
// secret references. Authorization and persistence are owned by the store.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/fredsm/conflux-service-hub/internal/tlsmaterial"
	"golang.org/x/crypto/ssh"
)

var ErrKey=errors.New("vault key unavailable or invalid")
var ErrValue=errors.New("invalid vault secret")
var ErrCiphertext=errors.New("vault ciphertext authentication failed")
const MaxValue=64<<10

var idPattern=regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
func ValidID(id string)bool{return idPattern.MatchString(id)}
func ReferenceID(ref string)(string,bool){
	id,ok:=strings.CutPrefix(ref,"vault://")
	return id,ok&&ValidID(id)
}
func Fingerprint(key []byte)[]byte{
	h:=sha256.New();h.Write([]byte("conflux/vault/key/v1:"));h.Write(key);return h.Sum(nil)
}
func aad(id,kind string,version,keyVersion int64)[]byte{
	// The identifiers are validated and types fixed; NUL is not permitted.
	return []byte(fmt.Sprintf("conflux/vault/v1\x00%s\x00%s\x00%d\x00%d",id,kind,version,keyVersion))
}
func Seal(key []byte,id,kind string,version,keyVersion int64,value []byte)([]byte,[]byte,error){
	if len(key)!=32{return nil,nil,ErrKey}
	if !ValidID(id)||version<1||keyVersion<1||ValidateValue(kind,value)!=nil{return nil,nil,ErrValue}
	block,e:=aes.NewCipher(key);if e!=nil{return nil,nil,ErrKey}
	gcm,e:=cipher.NewGCM(block);if e!=nil{return nil,nil,ErrKey}
	nonce:=make([]byte,gcm.NonceSize());if _,e=rand.Read(nonce);e!=nil{return nil,nil,e}
	return nonce,gcm.Seal(nil,nonce,value,aad(id,kind,version,keyVersion)),nil
}
func Open(key []byte,id,kind string,version,keyVersion int64,nonce,ciphertext []byte)([]byte,error){
	if len(key)!=32{return nil,ErrKey}
	if !ValidID(id)||version<1||keyVersion<1||len(nonce)!=12||len(ciphertext)<16||len(ciphertext)>MaxValue+16{return nil,ErrCiphertext}
	block,e:=aes.NewCipher(key);if e!=nil{return nil,ErrKey}
	gcm,e:=cipher.NewGCM(block);if e!=nil{return nil,ErrKey}
	value,e:=gcm.Open(nil,nonce,ciphertext,aad(id,kind,version,keyVersion))
	if e!=nil{return nil,ErrCiphertext}
	if ValidateValue(kind,value)!=nil{clear(value);return nil,ErrCiphertext}
	return value,nil
}
func ValidType(kind string)bool{
	switch kind{
	case "password","api-key","api-token","username-password","private-key","ssh-host-key","certificate","tls-keypair","ca-keypair","csr-request","issued-public","encryption-key","mac-key","signing-key","verification-key","generic","secret-json":return true
	};return false
}
func ValidateValue(kind string,b []byte)error{
	if len(b)==0||len(b)>MaxValue||!ValidType(kind)||!json.Valid(b){return ErrValue}
	switch kind{
	case "ssh-host-key":
		var s string
		if json.Unmarshal(b,&s)!=nil{return ErrValue}
		key:=[]byte(s);defer clear(key)
		signer,e:=ssh.ParsePrivateKey(key);if e!=nil||signer.PublicKey().Type()!=ssh.KeyAlgoED25519{return ErrValue}
	case "csr-request":
        if _,_,e:=tlsmaterial.ParseCSRValue(b);e!=nil{return ErrValue}
    case "issued-public":
        if _,e:=tlsmaterial.ParsePublicIdentity(b);e!=nil{return ErrValue}
    case "ca-keypair":
		if _,_,e:=tlsmaterial.ParseCAKeypair(b);e!=nil{return ErrValue}
	case "tls-keypair":
		if _,_,e:=tlsmaterial.ParseKeypair(b);e!=nil{return ErrValue}
	case "username-password":
		var v map[string]string
		if json.Unmarshal(b,&v)!=nil||len(v)!=2||v["username"]==""||v["password"]==""{return ErrValue}
	case "secret-json":
		var v any
		if json.Unmarshal(b,&v)!=nil{return ErrValue}
		switch v.(type){case map[string]any,[]any:default:return ErrValue}
	default:
		var s string
		if json.Unmarshal(b,&s)!=nil||s==""{return ErrValue}
		if IsPayloadKeyType(kind){
			raw,e:=base64.StdEncoding.Strict().DecodeString(s);defer clear(raw)
			if e!=nil|| (kind!="encryption-key" && base64.StdEncoding.EncodeToString(raw)!=s)||!validPayloadKeyLength(kind,len(raw)){return ErrValue}
		}
	}
	return nil
}

func IsPayloadKeyType(kind string) bool {
	switch kind {
	case "encryption-key","mac-key","signing-key","verification-key":return true
	}
	return false
}
func validPayloadKeyLength(kind string,n int)bool{
	if kind=="mac-key"{return n>=32&&n<=64}
	return n==32
}
