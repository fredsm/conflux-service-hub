package updater

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/schema"
)

type Systemd struct{ address, legacy string }
func validateAddress(address string) error {
	h,p,e:=net.SplitHostPort(address);if e!=nil{return e}
	ip:=net.ParseIP(h);n,e:=strconv.Atoi(p)
	if ip==nil||!ip.IsLoopback()||e!=nil||n<1||n>65535{return fmt.Errorf("invalid loopback health address")}
	return nil
}
func NewSystemd(address string)(Systemd,error){return NewSystemdWithLegacy(address,"127.0.0.1:8443")}
func NewSystemdWithLegacy(address,legacy string)(Systemd,error){
	if e:=validateAddress(address);e!=nil{return Systemd{},e}
	if e:=validateAddress(legacy);e!=nil{return Systemd{},e}
	return Systemd{address:address,legacy:legacy},nil
}
func systemctl(ctx context.Context,args ...string)(string,error){
	c,cancel:=context.WithTimeout(ctx,45*time.Second);defer cancel()
	b,e:=exec.CommandContext(c,"/usr/bin/systemctl",args...).CombinedOutput()
	if e!=nil{return "",fmt.Errorf("systemctl: %w: %s",e,b)}
	return strings.TrimSpace(string(b)),nil
}
func(Systemd)Stop(ctx context.Context)error{_,e:=systemctl(ctx,"stop","conflux.service");return e}
func(Systemd)Start(ctx context.Context)error{_,_=systemctl(ctx,"reset-failed","conflux.service");_,e:=systemctl(ctx,"start","conflux.service");return e}
func(s Systemd)Healthy(ctx context.Context,version string)error{return s.HealthySchema(ctx,version,0)}
func(s Systemd)HealthySchema(ctx context.Context,version string,expected int)error{
	ctx,cancel:=context.WithTimeout(ctx,30*time.Second);defer cancel()
	client:=&http.Client{Timeout:2*time.Second,Transport:&http.Transport{},CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
	defer client.CloseIdleConnections()
	for {
		if s.probe(ctx,client,version,expected)==nil{return nil}
		select{case <-ctx.Done():return fmt.Errorf("release %s failed health verification: %w",version,ctx.Err());case <-time.After(time.Second):}
	}
}
func(s Systemd)probe(ctx context.Context,c *http.Client,v string,expected int)error{
	pid,e:=systemctl(ctx,"show","--property=MainPID","--value","conflux.service");if e!=nil{return e}
	n,e:=strconv.Atoi(pid);if e!=nil||n<=0{return fmt.Errorf("no service process")}
	exe,e:=os.Readlink(filepath.Join("/proc",pid,"exe"));if e!=nil{return e}
	if exe!=filepath.Join("/opt/conflux/releases",v,"conflux"){return fmt.Errorf("unexpected executable")}
	var ready struct{Status string `json:"status"`;Version string `json:"version"`;Schema int `json:"database_schema"`}
	if e=readProbe(ctx,c,s.address,"/internal/ready",&ready);e==nil&&ready.Status=="ok"&&ready.Version==v&&schema.Supported(ready.Schema)&&(expected==0||expected==ready.Schema){return nil}
	// Legacy fallback is solely for a Stage 2 source or schema-3 release.
	if expected!=0&&expected!=schema.Legacy{return fmt.Errorf("schema-aware health probe failed")}
	var health,system map[string]string
	if e=readProbe(ctx,c,s.legacy,"/healthz",&health);e!=nil||health["status"]!="ok"{return fmt.Errorf("legacy health failed")}
	if e=readProbe(ctx,c,s.legacy,"/management/v1/system",&system);e!=nil||system["version"]!=v||system["database"]!="ready"{return fmt.Errorf("legacy version or database mismatch")}
	return nil
}
func readProbe(ctx context.Context,c *http.Client,address,path string,result any)error{
	req,e:=http.NewRequestWithContext(ctx,"GET","http://"+address+path,nil);if e!=nil{return e}
	resp,e:=c.Do(req);if e!=nil{return e}
	defer resp.Body.Close()
	if resp.StatusCode!=200{return fmt.Errorf("health endpoint failed")}
	return json.NewDecoder(io.LimitReader(resp.Body,65536)).Decode(result)
}
