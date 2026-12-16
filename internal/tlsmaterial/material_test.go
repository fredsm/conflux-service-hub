package tlsmaterial_test

import(
	"crypto/x509"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/testutil"
	"github.com/fredsm/conflux-service-hub/internal/tlsmaterial"
)

func TestTrustAndKeypairValidation(t *testing.T){
	now:=time.Unix(1800000000,0)
	ca:=testutil.NewCA(t,now,"Private root")
	other:=testutil.NewCA(t,now,"Other root")
	server,key:=ca.Issue(t,now,x509.ExtKeyUsageServerAuth,"maps.internal",now.Add(48*time.Hour))
	client,clientKey:=ca.Issue(t,now,x509.ExtKeyUsageClientAuth,"watch.internal",now.Add(time.Hour))
	value:=testutil.PairJSON(t,server+ca.PEM,key)
	defer clear(value)
	trust,info,e:=tlsmaterial.BuildTrust("custom",[][]byte{[]byte(ca.PEM)},now)
	if e!=nil||info.CustomAuthorityCount!=1||info.EarliestCustomExpiry!=ca.Cert.NotAfter.Unix(){t.Fatalf("trust %+v %v",info,e)}
	meta,e:=tlsmaterial.VerifyKeypair(value,trust,"server",[]string{"maps.internal"},now)
	if e!=nil||len(meta.SHA256)!=64||meta.ChainLength!=2||meta.NotAfter!=now.Add(48*time.Hour).Unix(){t.Fatalf("certificate %+v %v",meta,e)}
	for _,bad:=range []struct{usage string; names []string; at time.Time}{
		{"client",nil,now},{"server",[]string{"wrong.internal"},now},{"server",nil,now},{"server",[]string{"maps.internal"},now.Add(49*time.Hour)},
	}{
		if _,e=tlsmaterial.VerifyKeypair(value,trust,bad.usage,bad.names,bad.at);e==nil{t.Fatalf("accepted bad certificate profile %+v",bad)}
	}
	clientValue:=testutil.PairJSON(t,client,clientKey);defer clear(clientValue)
	if _,e=tlsmaterial.VerifyKeypair(clientValue,trust,"client",nil,now);e!=nil{t.Fatal(e)}
	wrong,_,e:=tlsmaterial.BuildTrust("custom",[][]byte{[]byte(other.PEM)},now);if e!=nil{t.Fatal(e)}
	if _,e=tlsmaterial.VerifyKeypair(value,wrong,"server",[]string{"maps.internal"},now);e==nil{t.Fatal("accepted unknown issuer")}
	for _,bad:=range [][]byte{
		testutil.PairJSON(t,server,clientKey),
		testutil.PairJSON(t,server+other.PEM,key),
		testutil.PairJSON(t,ca.PEM,key),
		testutil.PairJSON(t,server+key,key),
		testutil.PairJSON(t,server,key+clientKey),
		testutil.PairJSON(t,"-----BEGIN CERTIFICATE-----\nbad\n-----END CERTIFICATE-----\n"+server,key),
	}{
		if _,_,e=tlsmaterial.ParseKeypair(bad);e==nil{t.Fatal("accepted malformed or mismatched pair")}
		clear(bad)
	}
	for _,bad:=range [][]byte{[]byte(server),[]byte(key),[]byte(ca.PEM+ca.PEM),[]byte("junk"+ca.PEM)}{
		if _,_,e=tlsmaterial.BuildTrust("custom",[][]byte{bad},now);e==nil{t.Fatal("accepted invalid CA material")}
	}
	if _,_,e=tlsmaterial.BuildTrust("custom",[][]byte{[]byte(ca.PEM)},now.Add(366*24*time.Hour));e==nil{t.Fatal("accepted expired CA")}
	if _,_,e=tlsmaterial.BuildTrust("system",[][]byte{[]byte(ca.PEM)},now);e==nil{t.Fatal("system profile accepted custom roots")}
}
