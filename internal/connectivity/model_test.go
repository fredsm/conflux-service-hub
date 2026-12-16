package connectivity

import "testing"

func upstream(origin string, plain bool) Definition {
	return Definition{ID:"origin", Name:"Upstream", Kind:UpstreamKind, Configuration:Configuration{Upstream:&Upstream{Origin:origin, AllowPlainHTTP:plain}}}
}
func listener(id, addr, protocol string) Definition {
	return Definition{ID:id, Name:id, Kind:ListenerKind, Configuration:Configuration{Listener:&Listener{Address:addr, Protocol:protocol}}}
}
func route(id, listenerID, host, prefix, target string) Definition {
	return Definition{ID:id, Name:id, Kind:RouteKind, Configuration:Configuration{Route:&Route{ListenerID:listenerID, Host:host, PathPrefix:prefix, FluxID:target, Action:"read"}}}
}

func TestConnectivityTypedValidation(t *testing.T) {
	for _, tc := range []struct { origin string; plain, valid bool }{
		{"https://valhalla.internal:443",false,true},
		{"https://[2001:db8::1]:8443",false,true},
		{"http://127.0.0.1:8002",true,true},
		{"http://127.0.0.1:8002",false,false},
		{"https://example.com",true,false},
		{"https://user:password@example.com",false,false},
		{"https://example.com?token=secret",false,false},
		{"https://example.com/#fragment",false,false},
		{"https://example.com:0",false,false},
		{"https://example.com:",false,false},
		{"https://[example.com]",false,false},
		{"https://example.com/private",false,false},
		{"file:///var/lib/conflux",false,false},
	} {
		if got := upstream(tc.origin,tc.plain).Validate()==nil; got!=tc.valid { t.Errorf("origin %q validity = %t",tc.origin,got) }
	}
	for _, tc := range []struct{ addr, protocol string; valid bool }{
		{"127.0.0.1:8080","http",true},
		{"0.0.0.0:443","https",true},
		{"[::]:443","https",true},
		{"[::1]:443","https",true},
		{"0.0.0.0:80","http",false},
		{"127.0.0.1:0","https",false},
		{"localhost:443","https",false},
		{"[::ffff:127.0.0.1]:443","https",false},
		{"224.0.0.1:443","https",false},
		{"127.0.0.1:443","tcp",false},
	} {
		if got := listener("edge",tc.addr,tc.protocol).Validate()==nil; got!=tc.valid { t.Errorf("listener %q validity = %t",tc.addr,got) }
	}
	for _, p := range []string{"", "maps", "//maps", "/maps/../secret", "/maps/%2e", "/maps?secret=1", "/maps/", "/maps\\secret"} {
		if ValidPath(p) { t.Errorf("accepted ambiguous path %q",p) }
	}
	for _, p := range []string{"/","/maps","/maps/usa.pmtiles","/v1/route"} {
		if !ValidPath(p) { t.Errorf("rejected canonical path %q",p) }
	}
	for _, tc := range []struct{ root string; valid bool }{{"/srv/maps",true},{"/mnt/nas/maps",true},{"/",false},{"relative",false},{"/srv/../etc",false},{"/srv//maps",false}} {
		d := Definition{ID:"maps", Name:"Maps", Kind:StorageKind, Configuration:Configuration{Storage:&Storage{Root:tc.root}}}
		if got := d.Validate()==nil; got!=tc.valid { t.Errorf("root %q validity = %t",tc.root,got) }
	}
	d := upstream("https://example.com",false)
	d.Storage=&Storage{Root:"/srv/maps"}
	if d.Validate()==nil { t.Fatal("accepted mixed kinds") }
}

func TestConnectivityGraphAndRouter(t *testing.T) {
	edge:=listener("edge","0.0.0.0:9443","https")
	other:=listener("other","127.0.0.1:9444","http")
	base:=[]Definition{
		edge,other,
		route("default","edge","*","/","default-flux"),
		route("maps","edge","*","/maps","maps-flux"),
		route("host","edge","maps.example.test","/","host-flux"),
		route("specific","edge","maps.example.test","/tiles","tiles-flux"),
	}
	for _, bad := range []Definition{
		listener("conflict","127.0.0.1:9443","https"),
		listener("conflict","[::]:9443","https"),
		route("duplicate","edge","*","/maps","other-flux"),
		route("orphan","missing","*","/","other-flux"),
	} {
		if ValidateGraph(append(append([]Definition{},base...),bad))==nil { t.Errorf("accepted conflicting or orphaned %s",bad.ID) }
	}
	router,err:=CompileRouter(base)
	if err!=nil { t.Fatal(err) }
	for _,tc:=range []struct{listener,host,path,target string}{
		{"edge","other.example.test","/maps/usa","maps-flux"},
		{"edge","other.example.test","/maps-other","default-flux"},
		{"edge","maps.example.test","/maps/usa","host-flux"},
		{"edge","maps.example.test","/tiles/usa","tiles-flux"},
		{"other","maps.example.test","/tiles/usa",""},
		{"edge","maps.example.test","/tiles/%2f",""},
		{"edge","maps.example.test:9443","/tiles",""},
	} {
		r,ok:=router.Match(tc.listener,tc.host,tc.path)
		if (tc.target!="")!=ok || r.FluxID!=tc.target { t.Errorf("match %+v => %+v %v",tc,r,ok) }
	}
	// Mutating the caller's input cannot change compiled routing.
	base[2].Route.FluxID="changed"
	if r,_:=router.Match("edge","other.example.test","/");r.FluxID!="default-flux"{t.Fatal("router shares mutable configuration")}
}
