package connectivity

import (
 "net/url"
 "strings"
)

// DAV permits exact UTF-8 filesystem names under a canonical configured route.
// No cleaning, double decoding, encoded separators or alternate spellings.
func ValidDAVPath(p string) bool {
 if !strings.HasPrefix(p,"/")||len(p)>1024{return false}
 if p=="/"{return true}
 name:=strings.TrimSuffix(strings.TrimPrefix(p,"/"),"/")
 return name!=""&&ValidFileRelativePath(name)
}
func CanonicalDAVURL(u *url.URL) bool {
 if u==nil||u.Opaque!=""||u.User!=nil||u.Fragment!=""||!ValidDAVPath(u.Path){return false}
 return u.EscapedPath()==(&url.URL{Path:u.Path}).EscapedPath()
}
func DAVAction(method string) string {
 switch method {
 case "GET","HEAD","OPTIONS","PROPFIND":return "read"
 case "PUT","MKCOL","DELETE","MOVE":return "write"
 }
 return ""
}
