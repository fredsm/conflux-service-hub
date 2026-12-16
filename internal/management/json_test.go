package management

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestJSONContract(t *testing.T) {
	for _,tc:=range []struct{contentType,body string;status int}{
		{"application/json",`{"name":"ok"}`,0},
		{"text/plain",`{"name":"ok"}`,415},
		{"application/json",`{"unknown":"secret"}`,400},
		{"application/json",`{"name":"ok"} {}`,400},
		{"application/json",`{"name":"`+strings.Repeat("x",1<<20)+`"}`,413},
	}{
		r:=httptest.NewRequest("POST","/",strings.NewReader(tc.body));r.Header.Set("Content-Type",tc.contentType)
		w:=httptest.NewRecorder()
		var dst struct{Name string `json:"name"`}
		status,code:=DecodeJSON(w,r,&dst)
		if status!=tc.status||strings.Contains(code,"secret"){t.Fatalf("got %d %s; want %d",status,code,tc.status)}
	}
}
