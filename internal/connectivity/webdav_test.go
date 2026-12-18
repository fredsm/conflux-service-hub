package connectivity

import (
 "net/url"
 "testing"
)
func TestDAVPathAndRoute(t *testing.T){
 for _,raw:=range []string{"/dav/a%20b","/dav/%E2%98%83","/dav/dir/"}{
  u,e:=url.Parse(raw);if e!=nil||!CanonicalDAVURL(u){t.Fatalf("rejected %s",raw)}
 }
 for _,raw:=range []string{"/dav/a%2Fb","/dav/%2e%2e/x","/dav/%252e","/dav/a//b","/dav/.conflux-staging/x"}{
  u,e:=url.Parse(raw);if e==nil&&CanonicalDAVURL(u){t.Fatalf("accepted %s",raw)}
 }
 r:=&Router{routes:[]Route{{ListenerID:"edge",Host:"*",PathPrefix:"/dav",FluxID:"dav",Action:"webdav"},{ListenerID:"edge",Host:"*",PathPrefix:"/dav/private",FluxID:"legacy",Action:"read"}}}
 if route,ok:=r.Match("edge","example.com","/dav/a b");!ok||route.FluxID!="dav"||!route.MethodAllowed("PROPFIND")||!route.MethodAllowed("MOVE"){t.Fatal("DAV route")}
 if _,ok:=r.Match("edge","example.com","/dav/private/a b");ok{t.Fatal("fell through legacy route")}
 if route,ok:=r.Match("edge","example.com","/dav/private/a");!ok||route.MethodAllowed("PROPFIND"){t.Fatal("legacy route")}
}
