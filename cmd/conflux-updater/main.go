package main

import (
 "context"
 "encoding/json"
 "flag"
 "fmt"
 "os"
 "os/signal"
 "syscall"
 "github.com/fredsm/conflux-service-hub/internal/updater"
 "github.com/fredsm/conflux-service-hub/internal/startup"
 "path/filepath"
)

func run()error{
 info:=flag.Bool("build-info",false,"show independent updater version and protocol")
 self:=flag.Bool("self-update",false,"stage signed standalone updater from an offline bundle and dispatch supervisor")
 health:=flag.Bool("updater-health",false,"verify installed updater control service readiness")
 installedInfo:=flag.Bool("installed-updater-info",false,"query authenticated running updater build identity without executing its binary")
 localID:=flag.String("local-install-id","","installer journal ID for local Core activation/recovery")
 repo:=flag.String("repo","fredsm/conflux-service-hub","GitHub repository")
 key:=flag.String("key","/etc/conflux/release-public.pem","trusted Ed25519 public key")
 stage:=flag.Bool("stage",false,"stage verified release without activation")
 activate:=flag.Bool("activate",false,"stage and activate verified release")
 recoverUpdate:=flag.Bool("recover",false,"recover interrupted transaction")
 serve:=flag.Bool("serve-control",false,"serve restricted native update control")
 history:=flag.Bool("history",false,"show local update history as JSON")
 offline:=flag.String("offline","","directory containing signed manifest and package")
 prepare:=flag.String("prepare-install","","extract a verified full installation into a new directory")
 databasePath:=flag.String("database",startup.Env(startup.DatabaseEnv,startup.NativeDatabase),"local SQLite database path")
 listen:=flag.String("health-address",startup.Env(startup.HealthEnv,startup.HealthDefault),"dedicated loopback updater address")
 legacy:=flag.String("legacy-health-address","127.0.0.1:8443","schema 3 loopback probe address")
 flag.Parse()
 modes:=0
 for _,v:=range []bool{*info,*self,*health,*installedInfo,*stage,*activate,*recoverUpdate,*history,*serve,*prepare!=""}{if v{modes++}}
 if modes>1||flag.NArg()!=0||((*recoverUpdate||*history||*serve)&&*offline!=""){return fmt.Errorf("conflicting updater options")}
 if *localID!=""&&(!*activate&&!*recoverUpdate||*key!=updater.TrustedReleaseKey){return fmt.Errorf("local installer authorization only permits Core activation/recovery with pinned key")}
 if *info{return json.NewEncoder(os.Stdout).Encode(updater.BuildInfo())}
 if os.Geteuid()!=0{return fmt.Errorf("run updater as root")}
 const root="/opt/conflux"
 const state="/var/lib/conflux-updater"
 // A pending local install owns the host lifecycle. Read-only preparation,
 // diagnostics and the new broker health/start path remain possible.
 var localRelease string
 if *localID!="" {var e error;localRelease,e=updater.AuthorizeLocalCore(root,*localID);if e!=nil{return e}}
 if (*self||*stage||*activate||*recoverUpdate)&&updater.LocalInstallPending(root)&&localRelease==""{return fmt.Errorf("local installation pending; inspect installer journal")}
 if (*self||*stage||*activate||*recoverUpdate)&&updater.CombinedPending(state){return fmt.Errorf("combined update pending; inspect update manager and transaction history")}
 if localRelease!=""&&*activate&&*offline==""{return fmt.Errorf("local activation requires offline signed release")}
 database:=*databasePath
 if !filepath.IsAbs(database)||filepath.Clean(database)!=database{return fmt.Errorf("updater database must be a canonical absolute path")}
 ctx:=context.Background()
 if *health{return updater.ProbeUpdater(ctx,root,updater.BuildVersion)}
 if *installedInfo{info,e:=updater.InstalledUpdaterInfo(ctx,root);if e!=nil{return e};return json.NewEncoder(os.Stdout).Encode(info)}
 if *self{if *offline==""||*key!=updater.TrustedReleaseKey{return fmt.Errorf("self-update requires offline signed bundle and installed trust key")};if err:=updater.QueueOfflineUpdater(root,state,*offline,*key);err!=nil{return err};return updater.DispatchUpdater(ctx)}
 if *history{
  h,err:=updater.ReadHistory(root,state);if err!=nil{return err}
  enc:=json.NewEncoder(os.Stdout);enc.SetIndent("","  ");return enc.Encode(h)
 }
 svc,err:=updater.NewSystemdWithLegacy(*listen,*legacy);if err!=nil{return err}
 if *recoverUpdate{if localRelease!=""{if e:=updater.CheckLocalRecoveryTarget(state,localRelease);e!=nil{return e}};return updater.Recover(ctx,root,state,database,svc)}
 if *serve{ctx,cancel:=signal.NotifyContext(ctx,os.Interrupt,syscall.SIGTERM);defer cancel();return updater.ServeControl(ctx,root,state,database,*key,updater.GitHub{Repository:*repo,Token:os.Getenv("CONFLUX_GITHUB_TOKEN")},svc)}
 pub,err:=os.ReadFile(*key);if err!=nil{return err}
 var m updater.Manifest;var a updater.Asset;var data []byte
 if *offline!=""{
  m,a,data,err=updater.LoadOffline(*offline,pub)
  if err!=nil{return err}
 }else{
  g:=updater.GitHub{Repository:*repo,Token:os.Getenv("CONFLUX_GITHUB_TOKEN")}
  r,e:=g.Latest(ctx);if e!=nil{return e}
  raw,e:=g.Download(ctx,r,"manifest.json",1<<20);if e!=nil{return e}
  sig,e:=g.Download(ctx,r,"manifest.sig",64);if e!=nil{return e}
  m,a,err=updater.Verify(raw,sig,pub);if err!=nil{return err}
  if m.Version!=r.Tag||r.Draft||r.Prerelease||(m.Channel!=""&&m.Channel!="stable"){return fmt.Errorf("release tag or channel mismatch")}
  if *stage||*activate||*prepare!=""{
   data,err=g.Download(ctx,r,a.Name,a.Size);if err!=nil{return err}
  }
 }
 if localRelease!=""&&m.Version!=localRelease{return fmt.Errorf("signed release differs from authorized installation target")}
 fmt.Printf("Verified release %s: %s\n",m.Version,a.Name)
 if *prepare!=""{return updater.PrepareInstall(*prepare,a,data)}
 if !*stage && !*activate{return nil}
 if err=updater.StageVerified(root,m,a,data);err!=nil{return err}
 if *activate{return updater.ActivateManifest(ctx,root,state,database,m,svc)}
 return nil
}
func main(){if err:=run();err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}}
