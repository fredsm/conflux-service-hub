package updater
import("context";"encoding/json";"fmt";"net";"net/http";"os/exec";"os";"path/filepath";"strings";"strconv";"time";"io")
type Systemd struct{address string}
func NewSystemd(address string)(Systemd,error){
 h,p,e:=net.SplitHostPort(address);if e!=nil{return Systemd{},e}
 ip:=net.ParseIP(h);n,e:=strconv.Atoi(p);if ip==nil||!ip.IsLoopback()||e!=nil||n<1||n>65535{return Systemd{},fmt.Errorf("invalid loopback health address")}
 return Systemd{address},nil
}
func systemctl(ctx context.Context,args ...string)(string,error){
 c,cancel:=context.WithTimeout(ctx,45*time.Second);defer cancel()
 b,e:=exec.CommandContext(c,"/usr/bin/systemctl",args...).CombinedOutput()
 if e!=nil{return "",fmt.Errorf("systemctl: %w: %s",e,b)};return strings.TrimSpace(string(b)),nil
}
func(Systemd)Stop(ctx context.Context)error{_,e:=systemctl(ctx,"stop","conflux.service");return e}
func(Systemd)Start(ctx context.Context)error{_,_ = systemctl(ctx,"reset-failed","conflux.service");_,e:=systemctl(ctx,"start","conflux.service");return e}
func(s Systemd)Healthy(ctx context.Context,version string)error{
 ctx,cancel:=context.WithTimeout(ctx,30*time.Second);defer cancel()
 client:=&http.Client{Timeout:2*time.Second,Transport:&http.Transport{},CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 defer client.CloseIdleConnections()
 for{
 if s.probe(ctx,client,version)==nil{return nil}
 select{case <-ctx.Done():return fmt.Errorf("release %s failed health verification: %w",version,ctx.Err());case <-time.After(time.Second):}
 }
}
func(s Systemd)probe(ctx context.Context,c *http.Client,v string)error{
 pid,e:=systemctl(ctx,"show","--property=MainPID","--value","conflux.service");if e!=nil{return e}
 n,e:=strconv.Atoi(pid);if e!=nil||n<=0{return fmt.Errorf("no service process")}
 exe,e:=os.Readlink(filepath.Join("/proc",pid,"exe"));if e!=nil{return e}
 if exe!=filepath.Join("/opt/conflux/releases",v,"conflux"){return fmt.Errorf("unexpected executable")}
 for _,path:=range []string{"/healthz","/management/v1/system"}{
 req,e:=http.NewRequestWithContext(ctx,"GET","http://"+s.address+path,nil);if e!=nil{return e}
 resp,e:=c.Do(req);if e!=nil{return e}
 var m map[string]string
 e=json.NewDecoder(io.LimitReader(resp.Body,65536)).Decode(&m);resp.Body.Close()
 if e!=nil||resp.StatusCode!=200{return fmt.Errorf("health endpoint failed")}
 if path=="/healthz"&&m["status"]!="ok"{return fmt.Errorf("unhealthy")}
 if path!="/healthz"&&(m["version"]!=v||m["database"]!="ready"){return fmt.Errorf("version or database mismatch")}
 };return nil
}
