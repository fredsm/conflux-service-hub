package security

import (
	"crypto/sha256"
	"strings"
)

const clientTokenPrefix="cfx1_"

func NewClientToken()(string,error){
	token,err:=RandomToken();if err!=nil{return "",err}
	return clientTokenPrefix+token,nil
}

// The verifier is domain-separated from the browser session verifier.
func ClientTokenHash(token string)([]byte,bool){
	if !strings.HasPrefix(token,clientTokenPrefix){return nil,false}
	if _,ok:=TokenHash(strings.TrimPrefix(token,clientTokenPrefix));!ok{return nil,false}
	h:=sha256.Sum256([]byte("conflux/client/v1:"+token))
	return h[:],true
}
