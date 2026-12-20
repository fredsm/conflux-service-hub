package flux

import (
	"encoding/json"
	"strings"
	"testing"
)

func networkDraftForTest(kind string, settings string, refs ...string) Definition {
	return Definition{APIVersion: "conflux/v1alpha1", ID: "network", Name: "Network", Type: kind, Runtime: Embedded, ResourceRefs: refs, Settings: json.RawMessage(settings)}
}
func TestNetworkSettingsContracts(t *testing.T) {
	base := `"listener_id":"edge","destination_policy_id":"policy","idle_seconds":30,"max_duration_seconds":300,"max_sessions":4,"max_bytes_per_session":1048576`
	tcp := networkDraftForTest(TCPProxyType, "{"+base+`,"endpoint_id":"target","tls_mode":"passthrough","connect_timeout_seconds":5}`, "edge", "target", "policy")
	udp := networkDraftForTest(UDPProxyType, "{"+base+`,"endpoint_id":"target","max_datagram_bytes":1200,"max_packets_per_second":100}`, "edge", "target", "policy")
	forward := networkDraftForTest(HTTPForwardProxyType, "{"+base+`,"connect_timeout_seconds":5,"allow_connect":true,"allow_socks5":true}`, "edge", "policy")
	for _, d := range []Definition{tcp, udp, forward} {
		if err := ValidateManagedSettings(d); err != nil {
			t.Fatal(d.Type, err)
		}
		bad := d
		bad.Runtime = DedicatedWorker
		if ValidateManagedSettings(bad) == nil {
			t.Fatal("worker accepted")
		}
		bad = d
		bad.ResourceRefs = append(append([]string(nil), d.ResourceRefs...), "extra")
		if ValidateManagedSettings(bad) == nil {
			t.Fatal("extra grant")
		}
		bad = d
		bad.Settings = json.RawMessage(strings.TrimSuffix(string(d.Settings), "}") + `,"idle_seconds":30}`)
		if ValidateManagedSettings(bad) == nil {
			t.Fatal("duplicate field accepted")
		}
		bad = d
		bad.Settings = json.RawMessage(strings.TrimSuffix(string(d.Settings), "}") + `,"credential":"secret"}`)
		if ValidateManagedSettings(bad) == nil {
			t.Fatal("unknown field accepted")
		}
		bad = d
		bad.SecretRefs = []string{"vault://secret"}
		if ValidateManagedSettings(bad) == nil {
			t.Fatal("direct vault grant accepted")
		}
	}
	for _,d:=range []Definition{tcp,udp}{
 d.Settings=json.RawMessage(strings.TrimSuffix(string(d.Settings),"}")+`,"allow_socks5":false}`)
 if ValidateManagedSettings(d)==nil{t.Fatal("SOCKS option accepted on non-forward Flux")}
 }
 for _, cap := range Library() {
		if IsNetworkType(cap.ID) && cap.Available {
			t.Fatal("network capability advertised executable")
		}
	}
}
