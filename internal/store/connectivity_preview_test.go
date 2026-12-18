package store

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/flux"
	"github.com/fredsm/conflux-service-hub/internal/vault"
)

func TestRoutePreviewAndOfflineUpstreamStatus(t *testing.T){
	ctx:=context.Background();now:=time.Now();path:=filepath.Join(t.TempDir(),"db")
	s,err:=Open(ctx,path);if err!=nil{t.Fatal(err)};defer s.Close()
	v,err:=OpenVault(ctx,s,vault.NewKeyring(vault.DefaultKeyDir(path)),now);if err!=nil{t.Fatal(err)}
	if err=s.BootstrapAdmin(ctx,"admin-id","admin","hash");err!=nil{t.Fatal(err)}
	cred,err:=s.CredentialByName(ctx,"admin");if err!=nil{t.Fatal(err)}
	a:=SessionActor{UserID:cred.UserID,TokenHash:[]byte("session")}
	if _,err=s.CompleteLogin(ctx,cred,"session",a.TokenHash,now);err!=nil{t.Fatal(err)}
	put:=func(d connectivity.Definition){t.Helper();if _,err:=v.PutConnectivity(ctx,a,d,0,now);err!=nil{t.Fatalf("put %s: %v",d.ID,err)}}
	put(connectivity.Definition{ID:"edge",Name:"Edge",Kind:connectivity.ListenerKind,Configuration:connectivity.Configuration{Listener:&connectivity.Listener{Address:"127.0.0.1:9443",Protocol:"https"}}})
	for _,r:=range []struct{id,host,prefix,flux string}{{"wild","*","/maps/tile","wild-flux"},{"exact","maps.home","/maps","maps"},{"long","maps.home","/maps/tile","tile"}}{
		put(connectivity.Definition{ID:r.id,Name:r.id,Kind:connectivity.RouteKind,Configuration:connectivity.Configuration{Route:&connectivity.Route{ListenerID:"edge",Host:r.host,PathPrefix:r.prefix,FluxID:r.flux,Action:"read"}}})
	}
	if _,err=s.SaveFlux(ctx,flux.Definition{APIVersion:"conflux/v1alpha1",ID:"tile",Name:"Tile",Type:"cdn",Runtime:flux.Embedded,Enabled:true},0);err!=nil{t.Fatal(err)}
	preview:=func(host,path,method,id string,allowed bool)RoutePreview{
		t.Helper();r,err:=s.PreviewRoute(ctx,RoutePreviewRequest{ListenerID:"edge",Host:host,Path:path,Method:method})
		if err!=nil||r.RouteID!=id||r.MethodAllowed!=allowed||r.ListenerEnabled{t.Fatalf("preview %+v %v",r,err)};return r
	}
	if r:=preview("maps.home","/maps/tile/x","GET","long",true);r.TargetDesired!="enabled"||r.TargetRevision!=1||r.RequiredScope.Resource!="flux:tile"||r.HostDeclared{t.Fatal(r)}
	preview("maps.home","/maps/tile-x","GET","exact",true)
	preview("other.home","/maps/tile","POST","wild",false)
	if r:=preview("maps.home","/internal/ready","GET","",false);r.Code!="reserved_path"||r.Matched{t.Fatal(r)}
	if _,err=s.PreviewRoute(ctx,RoutePreviewRequest{ListenerID:"edge",Host:"maps.home",Path:"/maps%2ftile",Method:"GET"});err==nil{t.Fatal("ambiguous preview path")}
	put(connectivity.Definition{ID:"dav",Name:"DAV",Kind:connectivity.RouteKind,Configuration:connectivity.Configuration{Route:&connectivity.Route{ListenerID:"edge",Host:"maps.home",PathPrefix:"/dav",FluxID:"dav-files",Action:"webdav"}}})
	for _,tc:=range []struct{method,action string}{{"PROPFIND","read"},{"MKCOL","write"},{"MOVE","write"}}{
		r:=preview("maps.home","/dav/interior space",tc.method,"dav",true)
		if r.RequiredScope==nil||r.RequiredScope.Action!=tc.action||r.RequiredScope.Resource!="flux:dav-files"{t.Fatal(r)}
	}
	if r:=preview("maps.home","/dav","PATCH","dav",false);r.RequiredScope!=nil{t.Fatal(r)}
	protected:=[]netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9445")}
	up:=func(id,origin string,cidrs []string,loop bool){put(connectivity.Definition{ID:id,Name:id,Kind:connectivity.UpstreamKind,Configuration:connectivity.Configuration{Upstream:&connectivity.Upstream{Origin:origin,AllowPlainHTTP:true,AllowedCIDRs:cidrs,AllowLoopback:loop}}})}
	up("missing-cidrs","http://origin.invalid",nil,false)
	up("dns","http://unresolvable.invalid:9443",[]string{"192.168.1.0/24"},false)
	up("protected","http://127.0.0.1:9445",[]string{"127.0.0.1/32"},true)
	up("denied","http://192.168.2.1",[]string{"192.168.1.0/24"},false)
	for _,tc:=range []struct{id,code string;valid bool}{{"missing-cidrs","egress_allowlist_required",false},{"dns","configuration_valid",true},{"protected","egress_denied",false},{"denied","egress_denied",false}}{
		st,err:=v.UpstreamTransportStatus(ctx,tc.id,protected,now)
		if err!=nil||st.Code!=tc.code||st.Valid!=tc.valid||st.NetworkTested||st.Revision!=1{t.Fatalf("status %+v %v",st,err)}
	}
}
