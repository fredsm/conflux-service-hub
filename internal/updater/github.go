package updater

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "net/http"
 "regexp"
 "strings"
 "time"
)

var repoPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
type GitHub struct { Repository string; Token string }
type Release struct {
 Tag string `json:"tag_name"`
 Body string `json:"body"`
 Draft bool `json:"draft"`
 Prerelease bool `json:"prerelease"`
 Assets []struct { ID int64 `json:"id"`; Name string `json:"name"` } `json:"assets"`
}

func (g GitHub) get(ctx context.Context, path, accept string, limit int64) ([]byte,error) {
 if !repoPattern.MatchString(g.Repository) { return nil,errors.New("invalid repository") }
 req,err:=http.NewRequestWithContext(ctx,"GET","https://api.github.com/repos/"+g.Repository+path,nil)
 if err!=nil{return nil,err}
 req.Header.Set("Accept",accept)
 if g.Token!="" { req.Header.Set("Authorization","Bearer "+g.Token) }
 client:=&http.Client{Timeout:5*time.Minute,CheckRedirect:func(r *http.Request, via []*http.Request) error {
  if len(via)>=5 || r.URL.Scheme!="https" { return errors.New("unsafe redirect") }
  if r.URL.Host!="api.github.com" { r.Header.Del("Authorization") }
  return nil
 }}
 resp,err:=client.Do(req)
 if err!=nil{return nil,err}
 defer resp.Body.Close()
 if resp.StatusCode!=200{return nil,fmt.Errorf("GitHub HTTP %d",resp.StatusCode)}
 data,err:=io.ReadAll(io.LimitReader(resp.Body,limit+1))
 if err!=nil{return nil,err}
 if int64(len(data))>limit{return nil,errors.New("download exceeds limit")}
 return data,nil
}
func (g GitHub) Latest(ctx context.Context) (Release,error) {
 var r Release
 b,err:=g.get(ctx,"/releases/latest","application/vnd.github+json",1<<20)
 if err!=nil{return r,err}
 err=json.Unmarshal(b,&r)
 return r,err
}
func (g GitHub) Download(ctx context.Context,r Release,name string,limit int64)([]byte,error){
 var id int64
 for _,a:=range r.Assets { if a.Name==name { if id!=0 || a.ID<=0{return nil,errors.New("invalid asset ID")};id=a.ID } }
 if id==0{return nil,errors.New("missing release asset")}
 return g.get(ctx,fmt.Sprintf("/releases/assets/%d",id),"application/octet-stream",limit)
}

func (g GitHub) ByTag(ctx context.Context,version string)(Release,error){
 var r Release
 if !versionPattern.MatchString(version)||len(version)>80{return r,errors.New("invalid release tag")}
 b,e:=g.get(ctx,"/releases/tags/"+version,"application/vnd.github+json",1<<20)
 if e!=nil{return r,e};e=json.Unmarshal(b,&r);return r,e
}
func (g GitHub) Channel(ctx context.Context,channel string)(Release,error){
 if channel=="stable"{return g.Latest(ctx)}
 if channel!="development"{return Release{},errors.New("invalid channel")}
 raw,e:=g.get(ctx,"/releases?per_page=30","application/vnd.github+json",4<<20);if e!=nil{return Release{},e}
 var releases []Release
 if e=json.Unmarshal(raw,&releases);e!=nil{return Release{},e}
 var best Release
 for _,r:=range releases{
  if r.Draft||!r.Prerelease||!versionPattern.MatchString(r.Tag)||strings.Contains(r.Tag,"-"){continue}
  if best.Tag==""||checkUpgrade(best.Tag,r.Tag)==nil{best=r}
 }
 if best.Tag==""{return best,errors.New("no development release")}
 return best,nil
}
