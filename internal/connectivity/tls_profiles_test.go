package connectivity

import "testing"

func TestTLSProfileGraph(t *testing.T){
	ref:=VaultVersionRef{Ref:"vault://private-ca",Version:1}
	trust:=Definition{ID:"private",Name:"Private CA",Kind:TrustKind,Configuration:Configuration{Trust:&TrustProfile{Mode:"custom",Authorities:[]VaultVersionRef{ref}}}}
	cert:=Definition{ID:"server",Name:"Server",Kind:CertificateKind,Configuration:Configuration{Certificate:&CertificateProfile{Material:VaultVersionRef{Ref:"vault://server",Version:1},TrustProfileID:"private",Usage:"server",Names:[]string{"gateway.internal"}}}}
	client:=cert
	client.ID="client"
	client.Configuration.Certificate=&CertificateProfile{Material:VaultVersionRef{Ref:"vault://client",Version:1},TrustProfileID:"private",Usage:"client"}
	edge:=listener("edge","127.0.0.1:9443","https")
	edge.Listener.CertificateProfileID="server"
	edge.Listener.ClientTrustProfileID="private"
	up:=upstream("https://upstream.internal",false)
	up.Upstream.TrustProfileID="private"
	up.Upstream.ClientCertificateProfileID="client"
	defs:=[]Definition{trust,cert,client,edge,up}
	if err:=ValidateGraph(defs);err!=nil{t.Fatal(err)}
	if err:=ValidateGraph(defs[1:]);err==nil{t.Fatal("missing trust profile accepted")}
	edge.Listener.CertificateProfileID="client"
	if err:=ValidateGraph(defs);err==nil{t.Fatal("client cert accepted as server")}
	edge.Listener.CertificateProfileID="server"
	up.Upstream.ClientCertificateProfileID="server"
	if err:=ValidateGraph(defs);err==nil{t.Fatal("server cert accepted as client")}
	up.Upstream.ClientCertificateProfileID="client"
	if err:=ValidateGraph(defs);err!=nil{t.Fatal(err)}
	plain:=listener("plain","127.0.0.1:9080","http")
	plain.Listener.CertificateProfileID="server"
	if plain.Validate()==nil{t.Fatal("TLS field accepted on HTTP listener")}
	plainUp:=upstream("http://127.0.0.1:9000",true)
	plainUp.Upstream.TrustProfileID="private"
	if plainUp.Validate()==nil{t.Fatal("TLS field accepted on HTTP upstream")}
	for _,p:=range []TrustProfile{{Mode:"custom"},{Mode:"system",Authorities:[]VaultVersionRef{ref}},{Mode:"custom",Authorities:[]VaultVersionRef{ref,ref}},{Mode:"custom",Authorities:[]VaultVersionRef{{Ref:"vault://private-ca",Version:0}}}}{
		if p.Valid(){t.Fatalf("accepted invalid trust %+v",p)}
	}
}
