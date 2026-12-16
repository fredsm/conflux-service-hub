package management

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
)

// DecodeJSON is the common mutation contract. Call only after authorization.
// Return a fixed error code to callers; never echo parser details or payloads.
func DecodeJSON(w http.ResponseWriter,r *http.Request,dst any) (status int,code string) {
	media,_,err:=mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err!=nil||media!="application/json"{return http.StatusUnsupportedMediaType,"unsupported_media_type"}
	r.Body=http.MaxBytesReader(w,r.Body,1<<20)
	decoder:=json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err=decoder.Decode(dst);err!=nil{return decodeError(err)}
	if err=decoder.Decode(new(any));err!=io.EOF {
		if err!=nil{return decodeError(err)}
		return http.StatusBadRequest,"invalid_json"
	}
	return 0,""
}

func decodeError(err error)(int,string){
	var tooLarge *http.MaxBytesError
	if errors.As(err,&tooLarge){return http.StatusRequestEntityTooLarge,"request_too_large"}
	return http.StatusBadRequest,"invalid_json"
}
