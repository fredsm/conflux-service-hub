package management

import (
	"context"
	"net/http/httptest"
	"testing"
)

func TestBootstrapRoutes(t *testing.T) {
	h:=HandlerWithDatabase("test",func(context.Context)error{return nil})
	for path,want:=range map[string]int{"/":200,"/healthz":200,"/internal/ready":404,"/management/v1/system":401,"/management/v1/library":401,"/management/v1/events":401,"/management/v1/fluxes":401}{
		w:=httptest.NewRecorder()
		h.ServeHTTP(w,httptest.NewRequest("GET",path,nil))
		if w.Code!=want||w.Body.Len()==0{t.Fatalf("%s: %d, want %d",path,w.Code,want)}
	}
	probe:=ProbeHandler("test",func(context.Context)error{return nil})
	for _,path:=range []string{"/","/management/v1/system","/management/v1/fluxes"}{
		w:=httptest.NewRecorder()
		probe.ServeHTTP(w,httptest.NewRequest("GET",path,nil))
		if w.Code!=404{t.Fatalf("probe exposed %s",path)}
	}
}
