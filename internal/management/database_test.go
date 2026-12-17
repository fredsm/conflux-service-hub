package management

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
 "fmt"
 "github.com/fredsm/conflux-service-hub/internal/schema"
	"testing"
)

func TestDatabaseHealth(t *testing.T) {
	for _, fail := range []bool{false,true} {
		health:=func(context.Context)error{if fail{return errors.New("private database error")};return nil}
		for _,path:=range []string{"/healthz","/internal/ready"} {
			h:=ProbeHandler("test",health)
			w:=httptest.NewRecorder()
			h.ServeHTTP(w,httptest.NewRequest(http.MethodGet,path,nil))
			want:=200;if fail{want=503}
			if w.Code!=want||strings.Contains(w.Body.String(),"private database error"){t.Fatalf("%s: %d %s",path,w.Code,w.Body.String())}
			if !fail&&path=="/internal/ready"&&!strings.Contains(w.Body.String(),fmt.Sprintf(`"database_schema":%d`,schema.Current)){t.Fatal(w.Body.String())}
		}
	}
}
