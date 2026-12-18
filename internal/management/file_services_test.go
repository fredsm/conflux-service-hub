package management

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/orchestrator"
	"github.com/fredsm/conflux-service-hub/internal/runtime"
	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
)

func TestFileServiceDraftManagement(t *testing.T) {
	ctx := context.Background()
	db,err := store.Open(ctx,filepath.Join(t.TempDir(),"db"))
	if err != nil { t.Fatal(err) }
	defer db.Close()
	now := time.Unix(1700000000,0)
	if err = db.BootstrapAdmin(ctx,"admin-id","admin","hash"); err != nil { t.Fatal(err) }
	admin,err := db.CredentialByName(ctx,"admin")
	if err != nil { t.Fatal(err) }
	raw,err := security.RandomToken()
	if err != nil { t.Fatal(err) }
	hash,_ := security.TokenHash(raw)
	if _,err = db.CompleteLogin(ctx,admin,"session",hash,now); err != nil { t.Fatal(err) }
	a := store.SessionActor{UserID:admin.UserID,TokenHash:hash}
	root := connectivity.Definition{ID:"root",Name:"Root",Kind:connectivity.StorageKind,Configuration:connectivity.Configuration{
		Storage:&connectivity.Storage{Root:"/srv/nonexistent-test-root"},
	}}
	if _,err = db.PutConnectivity(ctx,a,root,0,now); err != nil { t.Fatal(err) }
	lib := runtime.NewLibrary()
	m := orchestrator.New(db,lib)
	defer m.Close(ctx)
	h,err := NewHumanAuth(db)
	if err != nil { t.Fatal(err) }
	h.now = func() time.Time { return now }
	h.AttachOrchestrator(m)
	handler := HandlerWithHumanSecurity("test",db.Health,lib.Catalog,m.List,h,m.Events)
	call := func(method,path,body string,proof bool,want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method,"https://localhost/management/v1"+path,strings.NewReader(body))
		r.AddCookie(&http.Cookie{Name:sessionCookie,Value:raw})
		if body != "" { r.Header.Set("Content-Type","application/json") }
		if proof { r.Header.Set("X-CSRF-Token",security.CSRFToken(raw)) }
		w := httptest.NewRecorder()
		handler.ServeHTTP(w,r)
		if w.Code != want { t.Fatalf("%s %s: %d want %d: %s",method,path,w.Code,want,w.Body.String()) }
		return w
	}
	share := `{"expected_revision":0,"definition":{"id":"share","name":"Share","kind":"file-share","file_share":{"storage_id":"root"}}}`
	call("PUT","/connectivity/share",share,false,403)
	call("PUT","/connectivity/share",share,true,200)
 status:=call("GET","/file-services/status","",false,200)
 if !strings.Contains(status.Body.String(),`"enabled":false`)||!strings.Contains(status.Body.String(),`"pending_uploads":0`){t.Fatal(status.Body.String())}
 status=call("GET","/connectivity/share/file-status","",false,200)
 if !strings.Contains(status.Body.String(),`"code":"read_only"`)||strings.Contains(status.Body.String(),"identity"){t.Fatal(status.Body.String())}
 call("POST","/connectivity/share/file-inventory","",false,403)
 call("POST","/connectivity/share/file-inventory","",true,503)
 unauth:=httptest.NewRecorder()
 handler.ServeHTTP(unauth,httptest.NewRequest("GET","https://localhost/management/v1/file-services/status",nil))
 if unauth.Code!=401{t.Fatalf("unprotected diagnostics: %d",unauth.Code)}
	d := flux.Definition{APIVersion:"conflux/v1alpha1",ID:"files",Name:"Files",Type:flux.WebDAVType,Runtime:flux.Embedded,Enabled:true,
		ResourceRefs:[]string{"share"},Settings:json.RawMessage(`{"share_id":"share","operations":["list","read"]}`)}
	body,_ := json.Marshal(map[string]any{"definition":d,"base_revision":0,"expected_token":""})
	w := call("PUT","/flux-drafts/files",string(body),true,200)
	var draft store.ManagedDraft
	if err = json.Unmarshal(w.Body.Bytes(),&draft); err != nil || draft.Token == "" { t.Fatalf("draft: %v %s",err,w.Body.String()) }
	if _,err = flux.FileSettingsFor(draft.Definition); err != nil { t.Fatal("typed settings redacted or altered") }
	token,_ := json.Marshal(map[string]string{"token":draft.Token})
	w = call("POST","/flux-drafts/files/validate",string(token),true,200)
	var verdict struct {
		Valid bool `json:"valid"`
		ConfigurationValid bool `json:"configuration_valid"`
		Activatable bool `json:"activatable"`
		ShareRevision int64 `json:"share_revision"`
		StorageRevision int64 `json:"storage_revision"`
	}
	if err = json.Unmarshal(w.Body.Bytes(),&verdict); err != nil || verdict.Valid || !verdict.ConfigurationValid || verdict.Activatable || verdict.ShareRevision != 1 || verdict.StorageRevision != 1 {
		t.Fatalf("validation: %+v %v",verdict,err)
	}
	call("POST","/flux-drafts/files/activate",string(token),true,400)
	if _,err := db.Flux(ctx,"files"); err == nil { t.Fatal("unexpected desired revision") }
}
