package flux

import (
	"encoding/json"
	"testing"
)

func TestFileSettingsContracts(t *testing.T) {
	d := Definition{APIVersion:"conflux/v1alpha1",ID:"files",Name:"Files",Type:FileServiceType,Runtime:Embedded,ResourceRefs:[]string{"share"},
		Settings:json.RawMessage(`{"share_id":"share","operations":["read","create"],"resume_retention_seconds":300}`)}
	s,err := FileSettingsFor(d)
	if err != nil || s.MaxFileBytes != 64<<20 || s.ResumeRetentionSeconds != 300 { t.Fatalf("%+v %v",s,err) }
	if ValidateManagedSettings(d) != nil { t.Fatal("managed settings rejected") }
	for _, raw := range []string{
		`{"share_id":"share","operations":["read","read"]}`,
		`{"share_id":"share","operations":["shell"]}`,
		`{"share_id":"share","operations":["read"],"password":"secret"}`,
		`{"share_id":"share","operations":["read"],"max_file_bytes":0}`,
		`{"share_id":"share","share_id":"other","operations":["read"]}`,
		`{"share_id":"share","operations":["read"],"idle_seconds":null}`,
		`{"share_id":"share","operations":["read"],"resume_retention_seconds":300}`,
	} {
		bad := d; bad.Settings = json.RawMessage(raw)
		if _,err := FileSettingsFor(bad); err == nil { t.Fatalf("accepted %s",raw) }
	}
	bad := d; bad.ResourceRefs = []string{"share","other"}
	if _,err := FileSettingsFor(bad); err == nil { t.Fatal("extra dependency") }
	for _, kind := range []string{SFTPType,WebDAVType} {
		bad := d; bad.Type = kind
		if _,err := FileSettingsFor(bad); err == nil { t.Fatal("unexpected protocol resume") }
		bad.Settings = json.RawMessage(`{"share_id":"share","operations":["read","list"]}`)
		if kind==SFTPType{
			bad.SecretRefs=[]string{"vault://host"}
			bad.Settings=json.RawMessage(`{"share_id":"share","operations":["read","list"],"bind":"127.0.0.1:2222","host_key_ref":"vault://host","host_key_version":1}`)
		}
		if _,err := FileSettingsFor(bad); err != nil { t.Fatal(err) }
	}
}
