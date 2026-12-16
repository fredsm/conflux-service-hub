package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/testutil"
	"github.com/fredsm/conflux-service-hub/internal/tlsmaterial"
)

type fixedResolver []netip.Addr
func(r fixedResolver)LookupNetIP(_ context.Context,_,_ string)([]netip.Addr,error){return r,nil}

func TestEgressFailClosed(t *testing.T){
	ctx:=context.Background()
	if _,err:=CompileEgress(nil,false,nil);err==nil{t.Fatal("missing explicit allowlist")}
	if _,err:=CompileEgress([]string{"0.0.0.0/0"},false,nil);err==nil{t.Fatal("unrestricted allowlist")}
	e,err:=CompileEgress([]string{"10.0.0.0/8","169.254.0.0/16","127.0.0.0/8"},true,[]netip.AddrPort{netip.MustParseAddrPort("10.0.0.3:443")});if err!=nil{t.Fatal(err)}
	for _,x:=range []string{"169.254.169.254:80","127.0.0.1:8443","127.0.0.1:8444","10.0.0.3:443","192.168.1.1:443"}{
		a:=netip.MustParseAddrPort(x);if e.Allows(a.Addr(),a.Port()){t.Fatalf("allowed %s",a)}
	}
	good:=netip.MustParseAddr("10.0.0.2")
	if ips,err:=e.Resolve(ctx,fixedResolver{good,good},"up.internal",443);err!=nil||len(ips)!=1||ips[0]!=good{t.Fatalf("allowed: %v %v",ips,err)}
	if _,err:=e.Resolve(ctx,fixedResolver{good,netip.MustParseAddr("169.254.169.254")},"up.internal",443);err==nil{t.Fatal("mixed DNS answer accepted")}
	noLoop,err:=CompileEgress([]string{"127.0.0.0/8"},false,nil);if err!=nil{t.Fatal(err)}
	if noLoop.Allows(netip.MustParseAddr("127.0.0.1"),9443){t.Fatal("implicit loopback")}
}

func TestRealMutualTLSAndScopedUpstream(t *testing.T){
	now:=time.Now()
	ca:=testutil.NewCA(t,now,"test CA")
	other:=testutil.NewCA(t,now,"other CA")
	roots,_,err:=tlsmaterial.BuildTrust("custom",[][]byte{[]byte(ca.PEM)},now);if err!=nil{t.Fatal(err)}
	badRoots,_,err:=tlsmaterial.BuildTrust("custom",[][]byte{[]byte(other.PEM)},now);if err!=nil{t.Fatal(err)}
	pair:=func(issuer testutil.CA,usage x509.ExtKeyUsage,host string,names []string)tls.Certificate{
		t.Helper()
		c,k:=issuer.Issue(t,now,usage,host,now.Add(time.Hour));raw:=testutil.PairJSON(t,c,k);defer clear(raw)
		p,_,err:=tlsmaterial.ValidatedKeypair(raw,roots,map[x509.ExtKeyUsage]string{x509.ExtKeyUsageServerAuth:"server",x509.ExtKeyUsageClientAuth:"client"}[usage],names,now)
		if err!=nil{t.Fatal(err)};return p
	}
	serverPair:=pair(ca,x509.ExtKeyUsageServerAuth,"edge.internal",[]string{"edge.internal"})
	clientPair:=pair(ca,x509.ExtKeyUsageClientAuth,"watch.internal",nil)
	cfg,err:=InboundTLS(serverPair,[]string{"edge.internal"},roots);if err!=nil{t.Fatal(err)}
	srv:=httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		if r.TLS==nil||len(r.TLS.VerifiedChains)==0{w.WriteHeader(403);return}
		if r.URL.Path=="/redirect"{http.Redirect(w,r,"http://127.0.0.1:8443/",302);return}
		w.WriteHeader(200)
	}))
	srv.TLS=cfg;srv.StartTLS();defer srv.Close()
	origin:="https://edge.internal:"+strings.Split(srv.Listener.Addr().String(),":")[1]
	u:=connectivity.Upstream{Origin:origin,AllowedCIDRs:[]string{"127.0.0.1/32"},AllowLoopback:true}
	resolver:=fixedResolver{netip.MustParseAddr("127.0.0.1")}
	newClient:=func(roots *x509.CertPool,p *tls.Certificate)*http.Client{
		t.Helper();tc,err:=OutboundTLS("edge.internal",roots,p);if err!=nil{t.Fatal(err)}
		cl,err:=UpstreamClient(u,tc,nil,resolver);if err!=nil{t.Fatal(err)}
		t.Cleanup(cl.CloseIdleConnections);return cl
	}
	cl:=newClient(roots,&clientPair)
	r,err:=cl.Get(origin+"/");if err!=nil{t.Fatal(err)};r.Body.Close();if r.StatusCode!=200{t.Fatal(r.StatusCode)}
	r,err=cl.Get(origin+"/redirect");if err!=nil{t.Fatal(err)};r.Body.Close();if r.StatusCode!=302{t.Fatal("followed redirect")}
	if _,err=cl.Get(srv.URL);err==nil{t.Fatal("cross-origin request")}
	req,_:=http.NewRequest("GET",origin,nil);req.Host="other.internal"
	if _,err=cl.Do(req);err==nil{t.Fatal("host override")}
	if r,err=newClient(roots,nil).Get(origin);err==nil{r.Body.Close();t.Fatal("missing client certificate")}
	if r,err=newClient(badRoots,&clientPair).Get(origin);err==nil{r.Body.Close();t.Fatal("untrusted server")}
	badSNI,err:=OutboundTLS("wrong.internal",roots,&clientPair);if err!=nil{t.Fatal(err)}
	wrong:=u;wrong.Origin=strings.Replace(origin,"edge.internal","wrong.internal",1)
	wc,err:=UpstreamClient(wrong,badSNI,nil,resolver);if err!=nil{t.Fatal(err)};defer wc.CloseIdleConnections()
	if r,err=wc.Get(wrong.Origin);err==nil{r.Body.Close();t.Fatal("wrong SNI accepted")}
}
