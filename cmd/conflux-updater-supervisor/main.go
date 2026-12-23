// Root-only, stable one-shot replacement and boot-guard executable.
package main
import (
 "context"
 "encoding/json"
 "flag"
 "fmt"
 "os"
 "time"
 "github.com/fredsm/conflux-service-hub/internal/updater"
)
var version="0.0.0-dev"
func run()error{
 info:=flag.Bool("build-info",false,"show independent supervisor version and replacement protocol")
 guard:=flag.Bool("guard-start",false,"recover an interrupted updater replacement before control starts")
 apply:=flag.Bool("apply",false,"apply one staged signed updater replacement")
 flag.Parse()
 if *info {if *guard||*apply||flag.NArg()!=0{return fmt.Errorf("conflicting supervisor options")};return json.NewEncoder(os.Stdout).Encode(map[string]any{"version":version,"replacement_protocol":updater.ReplacementProtocol})}
 if os.Geteuid()!=0||flag.NArg()!=0||*guard==*apply{return fmt.Errorf("select one supervisor operation as root")}
 const root="/opt/conflux";const state="/var/lib/conflux-updater"
 if *guard{return updater.GuardUpdaterStart(root,state)}
 if updater.LocalInstallPending(root){return fmt.Errorf("local installation pending; inspect installer journal")}
 ctx,cancel:=context.WithTimeout(context.Background(),4*time.Minute);defer cancel()
 return updater.SuperviseUpdater(ctx,root,state,updater.TrustedReleaseKey)
}
func main(){if e:=run();e!=nil{fmt.Fprintln(os.Stderr,e);os.Exit(1)}}
