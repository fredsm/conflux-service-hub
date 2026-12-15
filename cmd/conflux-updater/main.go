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
 flag.Parse()
 if os.Geteuid()!=0{return fmt.Errorf("run updater as root")}
 pub,err:=os.ReadFile(*key);if err!=nil{return err}
 g:=updater.GitHub{Repository:*repo,Token:os.Getenv("CONFLUX_GITHUB_TOKEN")}
 ctx:=context.Background()
 r,err:=g.Latest(ctx);if err!=nil{return err}
 raw,err:=g.Download(ctx,r,"manifest.json",1<<20);if err!=nil{return err}
 sig,err:=g.Download(ctx,r,"manifest.sig",64);if err!=nil{return err}
 m,a,err:=updater.Verify(raw,sig,pub);if err!=nil{return err}
 if m.Version!=r.Tag{return fmt.Errorf("release tag mismatch")}
 fmt.Printf("Verified release %s: %s\n",m.Version,a.Name)
 if !*stage{return nil}
 data,err:=g.Download(ctx,r,a.Name,a.Size);if err!=nil{return err}
 return updater.Stage("/opt/conflux",m,a,data)
}
func main(){if err:=run();err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}}
