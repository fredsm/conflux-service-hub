package updater

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/updatecontrol"
)

func TestControlRejectsUnboundedRequests(t *testing.T){
	root:=t.TempDir();state:=t.TempDir()
	if e:=os.Symlink("releases/v0.0.2",filepath.Join(root,"current"));e!=nil{t.Fatal(e)}
	if e:=os.Mkdir(filepath.Join(state,"updates"),0700);e!=nil{t.Fatal(e)}
	b:=&controlBroker{root:root,state:state,key:filepath.Join(state,"missing.pem")}
	if e:=b.load();e!=nil{t.Fatal(e)}
	for _,x:=range []struct{body string;status int}{
		{`{"action":"status"}`,200},
		{`{"action":"shell","command":"id"}`,400},
		{`{"action":"install","path":"/tmp/pkg"}`,400},
		{`{"action":"status"} {}`,400},
		{`{"action":"settings","channel":"development","automatic":"install"}`,400},
		{`{"action":"settings","channel":"stable","automatic":"check"}`,200},
		{`{"action":"settings","channel":"stable","automatic":"disabled"}`,200},
		{`{"action":"install","version":"v0.0.3"}`,503},
	}{
		w:=httptest.NewRecorder();b.handler(w,httptest.NewRequest(http.MethodPost,"/v1/control",strings.NewReader(x.body)))
		if w.Code!=x.status{t.Errorf("%s: got %d want %d",x.body,w.Code,x.status)}
	}
	s:=b.snapshot();if s.Current!="v0.0.2"||s.KeyReady||s.Automatic!="disabled"{t.Fatalf("status %+v",s)}
	b.status.Job=updatecontrol.Job{Action:"install",Phase:"activating",Started:123};b.status.Automatic="install"
	if e:=b.saveLocked();e!=nil{t.Fatal(e)}
	next:=&controlBroker{root:root,state:state,key:b.key}
	if e:=next.load();e!=nil{t.Fatal(e)}
	if next.status.Job.Phase!="interrupted"||next.status.Automatic!="disabled"{t.Fatal("interrupted update was not made safe")}
}
