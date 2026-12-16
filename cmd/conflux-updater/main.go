package main

import (
 "context"
 "flag"
 "fmt"
 "os"
 "github.com/fredsm/conflux-service-hub/internal/updater"
)

func run()error{
 repo:=flag.String("repo","fredsm/conflux-service-hub","GitHub repository")
 key:=flag.String("key","/etc/conflux/release-public.pem","trusted Ed25519 public key")
 stage:=flag.Bool("stage",false,"stage verified release without activation")
 activate:=flag.Bool("activate",false,"stage and activate verified release")
 recoverUpdate:=flag.Bool("recover",false,"recover interrupted transaction")
 listen:=flag.String("health-address","127.0.0.1:8443","loopback management address")
 flag.Parse()
 if os.Geteuid()!=0{return fmt.Errorf("run updater as root")}
 svc,err:=updater.NewSystemd(*listen);if err!=nil{return err}
 ctx:=context.Background()
 if *recoverUpdate{return updater.Recover(ctx,"/opt/conflux","/var/lib/conflux-updater","/var/lib/conflux/conflux.db",svc)}
 pub,err:=os.ReadFile(*key);if err!=nil{return err}
 g:=updater.GitHub{Repository:*repo,Token:os.Getenv("CONFLUX_GITHUB_TOKEN")}
 r,err:=g.Latest(ctx);if err!=nil{return err}
 raw,err:=g.Download(ctx,r,"manifest.json",1<<20);if err!=nil{return err}
 sig,err:=g.Download(ctx,r,"manifest.sig",64);if err!=nil{return err}
 m,a,err:=updater.Verify(raw,sig,pub);if err!=nil{return err}
 if m.Version!=r.Tag{return fmt.Errorf("release tag mismatch")}
 fmt.Printf("Verified release %s: %s\n",m.Version,a.Name)
 if !*stage && !*activate{return nil}
 data,err:=g.Download(ctx,r,a.Name,a.Size);if err!=nil{return err}
 if err=updater.Stage("/opt/conflux",m,a,data);err!=nil{return err}
 if *activate{return updater.Activate(ctx,"/opt/conflux","/var/lib/conflux-updater","/var/lib/conflux/conflux.db",m.Version,svc)}
 return nil
}
func main(){if err:=run();err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}}
