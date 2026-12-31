package management

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/testutil"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

func TestCertificateManagerBoundary(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "db")
	db, e := store.Open(ctx, p)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	now := time.Unix(1800000000, 0)
	v, e := store.OpenVault(ctx, db, vault.NewKeyring(vault.DefaultKeyDir(p)), now)
	if e != nil {
		t.Fatal(e)
	}
	if e = db.BootstrapAdmin(ctx, "admin-id", "admin", "hash"); e != nil {
		t.Fatal(e)
	}
	login := func(name, id string) (string, store.SessionActor) {
		t.Helper()
		c, e := db.CredentialByName(ctx, name)
		if e != nil {
			t.Fatal(e)
		}
		raw, e := security.RandomToken()
		if e != nil {
			t.Fatal(e)
		}
		hash, _ := security.TokenHash(raw)
		if _, e = db.CompleteLogin(ctx, c, id, hash, now); e != nil {
			t.Fatal(e)
		}
		return raw, store.SessionActor{UserID: c.UserID, TokenHash: hash}
	}
	admin, a := login("admin", "admin-session")
	if _, e = db.CreateUser(ctx, a, "operator-id", "operator", security.Operator, "hash", now); e != nil {
		t.Fatal(e)
	}
	operator, _ := login("operator", "operator-session")
	h, e := NewHumanAuth(db)
	if e != nil {
		t.Fatal(e)
	}
	h.now = func() time.Time { return now }
	h.AttachVault(v)
	handler := HandlerWithHumanSecurity("test", db.Health, nil, nil, h)
	call := func(method, path, body, token string, proof bool, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, "https://localhost/management/v1"+path, strings.NewReader(body))
		if token != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		}
		if proof {
			r.Header.Set("X-CSRF-Token", security.CSRFToken(token))
		}
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d want %d: %s", method, path, w.Code, want, w.Body.String())
		}
		out := w.Body.String()
		for _, forbidden := range []string{"PRIVATE KEY", `"ciphertext"`, `"private_key_pem"`} {
			if strings.Contains(out, forbidden) {
				t.Fatal("secret material returned")
			}
		}
		if strings.Contains(out, "BEGIN CERTIFICATE") && !strings.HasPrefix(path, "/certificate-requests") && !strings.HasSuffix(path, "/public-chain") {
			t.Fatal("unexpected PEM returned")
		}
		return out
	}
	valid := `{"id":"edge","name":"Edge","usage":"server","common_name":"edge.home","names":["edge.home","127.0.0.1"],"days":30}`
	call("GET", "/certificates", "", "", false, 401)
	call("GET", "/certificates", "", operator, false, 403)
	call("POST", "/certificates/self-signed", valid, operator, true, 403)
	call("POST", "/certificates/self-signed", valid, admin, false, 403)
	call("POST", "/certificates/self-signed", strings.Replace(valid, `"server"`, `"ca"`, 1), admin, true, 400)
	call("POST", "/certificates/self-signed", valid, admin, true, 201)
	call("POST", "/certificates/self-signed", valid, admin, true, 409)
	out := call("GET", "/certificates/edge", "", admin, false, 200)
	var detail store.CertificateMaterial
	if e = json.Unmarshal([]byte(out), &detail); e != nil || detail.Status != "current" || len(detail.Certificates) != 1 || !detail.Certificates[0].SelfSigned || detail.Certificates[0].CA {
		t.Fatal(out, e)
	}
	call("PUT", "/vault/edge/grants/any-flux", "", admin, true, 400)
	// Import an external CA and keypair, with no trust profile configured.
	root := testutil.NewCA(t, now, "Private root")
	cert, key := root.Issue(t, now, x509.ExtKeyUsageServerAuth, "origin.home", now.Add(time.Hour))
	encode := func(in store.CertificateImport) string {
		b, e := json.Marshal(in)
		if e != nil {
			t.Fatal(e)
		}
		defer clear(b)
		return string(b)
	}
	imp := store.CertificateImport{ID: "imported", Name: "Imported", Kind: "certificate", CertificatePEM: root.PEM}
	call("POST", "/certificates/import", encode(imp), admin, true, 201)
	imp.ID = "not-ca"
	imp.CertificatePEM = cert
	call("POST", "/certificates/import", encode(imp), admin, true, 400)
	imp = store.CertificateImport{ID: "pair", Name: "Pair", Kind: "tls-keypair", CertificatePEM: cert, PrivateKeyPEM: key}
	call("POST", "/certificates/import", encode(imp), admin, true, 201)
	if _, e = v.Create(ctx, a, store.VaultCreate{ID: "unrelated", Name: "Unrelated", Type: "password", Value: json.RawMessage(`"hidden"`)}, now); e != nil {
		t.Fatal(e)
	}
	call("GET", "/certificates/unrelated", "", admin, false, 404)
	out = call("GET", "/certificates?limit=100", "", admin, false, 200)
	if strings.Contains(out, "unrelated") || !strings.Contains(out, "imported") {
		t.Fatal("incorrect certificate inventory")
	}
	call("PATCH", "/vault/edge", `{"enabled":false,"expected_revision":1}`, admin, true, 200)
	out = call("GET", "/certificates/edge", "", admin, false, 200)
	if !strings.Contains(out, `"status":"disabled"`) {
		t.Fatal(out)
	}
	if _, e = db.CreateUser(ctx, a, "security-id", "security-admin", security.SecurityAdministrator, "hash", now); e != nil {
		t.Fatal(e)
	}
	securityAdmin, _ := login("security-admin", "security-session")
	ca := `{"id":"root","name":"Home Root","common_name":"Home Root","days":1825}`
	call("GET", "/certificate-authorities", "", "", false, 401)
	call("GET", "/certificate-authorities", "", securityAdmin, false, 403)
	call("POST", "/certificate-authorities", ca, securityAdmin, true, 403)
	call("POST", "/certificate-authorities", ca, admin, false, 403)
	call("POST", "/certificate-authorities", strings.Replace(ca, "1825", "3651", 1), admin, true, 400)
	call("POST", "/certificate-authorities", ca, admin, true, 201)
	call("POST", "/certificate-authorities", ca, admin, true, 409)
	out = call("GET", "/certificate-authorities/root", "", admin, false, 200)
	if e = json.Unmarshal([]byte(out), &detail); e != nil || detail.Status != "current" || len(detail.Certificates) != 1 || !detail.Certificates[0].CA || !detail.Certificates[0].SelfSigned {
		t.Fatal(out, e)
	}
	call("GET", "/certificate-authorities/edge", "", admin, false, 404)
	call("GET", "/vault/root", "", admin, false, 404)
	call("GET", "/certificates/root", "", admin, false, 404)
	call("PUT", "/vault/root/grants/any-flux", "", admin, true, 404)
	issue := `{"id":"issued","name":"Issued server","issuer_revision":1,"usage":"server","common_name":"issued.home","names":["issued.home"],"days":30}`
	call("POST", "/certificate-authorities/root/issue", issue, "", false, 401)
	call("POST", "/certificate-authorities/root/issue", issue, securityAdmin, true, 403)
	call("POST", "/certificate-authorities/root/issue", issue, admin, false, 403)
	call("POST", "/certificate-authorities/imported/issue", issue, admin, true, 404)
	call("POST", "/certificate-authorities/root/issue", strings.Replace(issue, `"server"`, `"ca"`, 1), admin, true, 400)
	call("POST", "/certificate-authorities/root/issue", strings.Replace(issue, `"issuer_revision":1`, `"issuer_revision":2`, 1), admin, true, 409)
	call("POST", "/certificate-authorities/root/issue", strings.Replace(issue, `"days":30`, `"days":366`, 1), admin, true, 400)
	out = call("POST", "/certificate-authorities/root/issue", issue, admin, true, 201)
	detail = store.CertificateMaterial{}
	if e = json.Unmarshal([]byte(out), &detail); e != nil || detail.Issuance == nil || detail.Issuance.IssuerID != "root" || len(detail.Certificates) != 2 || detail.Certificates[0].CA || detail.Certificates[0].SelfSigned {
		t.Fatal(out, e)
	}
	call("POST", "/certificate-authorities/root/issue", issue, admin, true, 409)
	out = call("GET", "/certificates/issued", "", admin, false, 200)
	if !strings.Contains(out, `"issuer_id":"root"`) {
		t.Fatal("missing issuance metadata")
	}
	csr := `{"id":"csr-local","name":"Local CSR","usage":"client","common_name":"device","names":[]}`
	call("POST", "/certificate-requests/generate", csr, securityAdmin, true, 403)
	call("POST", "/certificate-requests/generate", csr, admin, false, 403)
	out = call("POST", "/certificate-requests/generate", csr, admin, true, 201)
	var pending store.CSRDetail
	if e = json.Unmarshal([]byte(out), &pending); e != nil || pending.KeyCustody != "managed" || pending.CSRPEM == "" {
		t.Fatal(out, e)
	}
	call("GET", "/vault/csr-local", "", admin, false, 404)
	call("GET", "/certificate-requests/csr-local", "", operator, false, 403)
	impCSR := store.CSRImport{ID: "csr-external", Name: "External CSR", Usage: "client", CSRPEM: pending.CSRPEM}
	b, e := json.Marshal(impCSR)
	if e != nil {
		t.Fatal(e)
	}
	call("POST", "/certificate-requests/import", strings.TrimSuffix(string(b), "}")+`,"private_key_pem":"must-not-be-accepted"}`, admin, true, 400)
	out = call("POST", "/certificate-requests/import", string(b), admin, true, 201)
	var ext store.CSRDetail
	if e = json.Unmarshal([]byte(out), &ext); e != nil || ext.KeyCustody != "external" {
		t.Fatal(out, e)
	}
	sign := store.CSRSign{CSRRevision: store.CSRRevision{ExpectedRevision: 1, CSRSHA256: ext.SHA256}, IssuerID: "root", IssuerRevision: 1, Days: 30}
	b, e = json.Marshal(sign)
	if e != nil {
		t.Fatal(e)
	}
	call("POST", "/certificate-requests/csr-external/sign", string(b), securityAdmin, true, 403)
	call("POST", "/certificate-requests/csr-external/sign", string(b), admin, false, 403)
	out = call("POST", "/certificate-requests/csr-external/sign", string(b), admin, true, 201)
	var signed store.CSRResult
	if e = json.Unmarshal([]byte(out), &signed); e != nil || signed.Type != "issued-public" || signed.CertificatePEM == "" || signed.Issuance == nil || signed.Issuance.CSRSHA256 != ext.SHA256 {
		t.Fatal(out, e)
	}
	call("GET", "/certificates/csr-external/public-chain", "", admin, false, 200)
	call("GET", "/certificates/csr-external/public-chain", "", securityAdmin, false, 403)
	call("GET", "/certificates/pair/public-chain", "", admin, false, 404)
	call("GET", "/certificate-requests/csr-external", "", admin, false, 404)
	call("POST", "/certificate-authorities/root/retire", `{"expected_revision":1}`, securityAdmin, true, 403)
	call("POST", "/certificate-authorities/root/retire", `{"expected_revision":1}`, admin, false, 403)
	call("POST", "/certificate-authorities/root/retire", `{"expected_revision":2}`, admin, true, 409)
	call("POST", "/certificate-authorities/root/retire", `{"expected_revision":1}`, admin, true, 200)
	call("POST", "/certificate-authorities/root/issue", strings.Replace(issue, `"issued"`, `"late-issued"`, 1), admin, true, 409)
	call("PATCH", "/vault/root", `{"enabled":true,"expected_revision":2}`, admin, true, 404)
	call("DELETE", "/vault/root?expected_revision=2", "", admin, true, 404)
	call("GET", "/certificate-authorities/root", "", admin, false, 200)
	call("POST", "/certificate-authorities/root/retire", `{"expected_revision":2}`, admin, true, 409)
	events, e := db.ListAudit(ctx, 0, 100)
	if e != nil {
		t.Fatal(e)
	}
	seen := map[string]bool{}
	for _, event := range events {
		if event.Outcome == "success" && event.ActorID == a.UserID {
			seen[event.Action+"/"+event.TargetID] = true
		}
	}
	if !seen["certificate.generate/edge"] || !seen["certificate.import/imported"] || !seen["certificate.import/pair"] || !seen["certificate.authority.create/root"] || !seen["certificate.authority.retire/root"] || !seen["certificate.issue/issued"] {
		t.Fatal("certificate audit events missing")
	}
	now = now.Add(store.ReauthLifetime + time.Second)
	call("POST", "/certificate-authorities/root/issue", issue, admin, true, 403)
	call("POST", "/certificate-authorities", strings.Replace(ca, `"root"`, `"stale-root"`, 1), admin, true, 403)
	call("POST", "/certificates/self-signed", strings.Replace(valid, `"edge"`, `"stale"`, 1), admin, true, 403)
}
