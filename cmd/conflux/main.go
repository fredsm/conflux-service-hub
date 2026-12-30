package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
 "io"
 "log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/dataplane"
	"github.com/fredsm/conflux-service-hub/internal/core"
 "github.com/fredsm/conflux-service-hub/internal/diagnostics"
 "github.com/fredsm/conflux-service-hub/internal/reliability"
	"github.com/fredsm/conflux-service-hub/internal/ingress"
	"github.com/fredsm/conflux-service-hub/internal/management"
 "github.com/fredsm/conflux-service-hub/internal/maintenance"
 "github.com/fredsm/conflux-service-hub/internal/processing"
	"github.com/fredsm/conflux-service-hub/internal/schema"
 "github.com/fredsm/conflux-service-hub/internal/remoteagent"
 "github.com/fredsm/conflux-service-hub/internal/software"
	"github.com/fredsm/conflux-service-hub/internal/startup"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"github.com/fredsm/conflux-service-hub/internal/vault"
	"github.com/fredsm/conflux-service-hub/internal/workerproc"
)

var version = "0.0.1-dev"
var commit = "unknown"
var buildDate = "unknown"

func main() {
	if len(os.Args) > 1 && os.Args[1] == ingress.ChildArgument {
		if len(os.Args) != 2 || ingress.RunChild() != nil {
			os.Exit(1)
		}
		return
	}
	// Worker bootstrap is deliberately dispatched before any Core initialization.
	if len(os.Args) > 1 && os.Args[1] == workerproc.ChildArgument {
		if len(os.Args) != 2 || workerproc.RunChild() != nil {
			os.Exit(1)
		}
		return
	}
	if err:=diagnostics.ConfigureLogging(os.Stderr,os.Getenv("CONFLUX_LOG_LEVELS"));err!=nil {
 fmt.Fprintln(os.Stderr,"invalid CONFLUX_LOG_LEVELS");os.Exit(1)
 }
 if err := run(); err != nil {
  diagnostics.LogLifecycle("core","stopped",false)
		os.Exit(1)
	}
}

func loopback(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("Stage 3 management listeners must bind to a loopback IP")
	}
	return nil
}

func server(handler http.Handler) *http.Server {
	return &http.Server{Handler: handler, ErrorLog:log.New(io.Discard,"",0), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
}

func run() (resultErr error) {
	agentAddr:=flag.String("agent-listen",os.Getenv("CONFLUX_AGENT_LISTEN"),"dedicated agent mTLS IP:port (default disabled)")
 agentCert:=flag.String("agent-tls-cert",os.Getenv("CONFLUX_AGENT_TLS_CERT"),"agent listener server certificate PEM")
 agentKey:=flag.String("agent-tls-key",os.Getenv("CONFLUX_AGENT_TLS_KEY"),"agent listener server key PEM")
 agentCA:=flag.String("agent-client-ca",os.Getenv("CONFLUX_AGENT_CLIENT_CA"),"dedicated agent client CA PEM")
 addr := flag.String("listen", startup.Env("CONFLUX_LISTEN", "127.0.0.1:8443"), "management listen IP and port")
	mode := flag.String("management-mode", os.Getenv("CONFLUX_MANAGEMENT_MODE"), "local, direct-https, or trusted-proxy")
	trusted := flag.String("trusted-proxies", os.Getenv("CONFLUX_TRUSTED_PROXIES"), "comma-separated exact trusted proxy IPs")
	proxyHost := flag.String("proxy-host", os.Getenv("CONFLUX_PROXY_HOST"), "trusted proxy public hostname")
	probe := flag.String("health-listen", startup.Env(startup.HealthEnv, startup.HealthDefault), "dedicated loopback updater probe address")
	cert := flag.String("tls-cert", os.Getenv("CONFLUX_TLS_CERT"), "management TLS certificate")
	key := flag.String("tls-key", os.Getenv("CONFLUX_TLS_KEY"), "management TLS private key")
 requireInitialized:=flag.Bool("require-initialized-db",strings.HasPrefix(version,"v")||os.Getenv("CONFLUX_REQUIRE_INITIALIZED_DATABASE")=="true","refuse to create or migrate the application database at startup")
	database := flag.String("database", startup.Env(startup.DatabaseEnv, "data/conflux.db"), "local SQLite database path")
	forwardBinds := flag.String("forward-proxy-binds",os.Getenv("CONFLUX_FORWARD_PROXY_BINDS"),"comma-separated exact deployment-approved Forward Proxy addresses (default none)")
 udpBinds := flag.String("udp-binds",os.Getenv("CONFLUX_UDP_BINDS"),"comma-separated exact deployment-approved UDP Relay addresses (default none)")
 tcpBinds := flag.String("tcp-binds",os.Getenv("CONFLUX_TCP_BINDS"),"comma-separated exact deployment-approved TCP Proxy addresses (default none)")
 sftpBinds := flag.String("sftp-binds", os.Getenv("CONFLUX_SFTP_BINDS"), "comma-separated exact deployment-approved SFTP IP:port addresses (default none)")
	softwareDeployment := flag.Bool("enable-software-deployment",os.Getenv("CONFLUX_ENABLE_SOFTWARE_DEPLOYMENT")=="true","enable external deployment planning (default false)")
 softwareAcquisition := flag.Bool("enable-software-acquisition",os.Getenv("CONFLUX_ENABLE_SOFTWARE_ACQUISITION")=="true","enable protected software acquisition (default false)")
	fileServices := flag.Bool("enable-file-services", os.Getenv("CONFLUX_ENABLE_FILE_SERVICES") == "true", "enable HTTPS File Service, WebDAV and approved SFTP runtimes (default false)")
	writableRoots := flag.String("writable-storage-roots", os.Getenv("CONFLUX_WRITABLE_STORAGE_ROOTS"), "comma-separated explicitly writable subset of storage roots")
	storageRoots := flag.String("storage-roots", os.Getenv("CONFLUX_STORAGE_ROOTS"), "comma-separated exact operator-approved CDN storage roots (default: none)")
	keyDir := flag.String("vault-key-dir", os.Getenv("CONFLUX_VAULT_KEY_DIR"), "private Vault key directory (default: database path + .vault-keys)")
	rotateVault := flag.Bool("vault-rotate-key", false, "rotate Vault master key locally with service stopped")
	checkVault := flag.Bool("vault-check", false, "check Vault keys locally")
	showVersion := flag.Bool("version", false, "print version")
	buildInfo := flag.Bool("build-info", false, "print JSON build metadata")
	schemaOnly := flag.Bool("schema-version", false, "print database schema version")
	bootstrap := flag.String("bootstrap-admin", "", "provision first administrator locally")
	setupToken := flag.Bool("setup-token", false, "issue/rotate a one-time first-administrator setup token locally")
	recoverAdmin := flag.String("recover-admin", "", "reset an existing administrator locally")
	stdin := flag.Bool("password-stdin", false, "read provisioning password from stdin")
	minimum := flag.Int("password-min-length", 12, "minimum new password length in bytes (12-128)")
	maintenanceAction := flag.String("maintenance", "", "local check, checkpoint, backup, verify or restore")
 maintenanceSource := flag.String("maintenance-source", "", "source backup directory for verify or restore")
 maintenanceDestination := flag.String("maintenance-destination", "", "new private backup or restore directory")
 maintenanceKind := flag.String("maintenance-kind", "database", "backup kind: database or recovery")
 maintenanceConfirm := flag.Bool("maintenance-confirm", false, "confirm sensitive key export or restore staging")
 flag.Parse()
	if *minimum < 12 || *minimum > 128 {
		return errors.New("password minimum must be between 12 and 128 bytes")
	}
	if flag.NArg() != 0 || (*bootstrap != "" && *recoverAdmin != "") || (*stdin && *bootstrap == "" && *recoverAdmin == "") {
		return errors.New("conflicting arguments")
	}
	if (*rotateVault || *checkVault) && (*bootstrap != "" || *recoverAdmin != "" || *showVersion || *buildInfo || *schemaOnly || (*rotateVault && *checkVault)) {
		return errors.New("conflicting vault arguments")
	}
	if *setupToken {
		if *rotateVault || *checkVault || *bootstrap!="" || *recoverAdmin!="" || *showVersion || *buildInfo || *schemaOnly || *stdin || *maintenanceAction!="" || *maintenanceSource!="" || *maintenanceDestination!="" || *maintenanceKind!="database" || *maintenanceConfirm {return errors.New("conflicting setup-token arguments")}
		if err:=localSetupToken(context.Background(),*database);err!=nil{fmt.Fprintln(os.Stderr,err);return err}
		return nil
	}
	if *keyDir == "" {
		*keyDir = vault.DefaultKeyDir(*database)
	}
	if *maintenanceAction != "" {
 if *rotateVault || *checkVault || *bootstrap != "" || *recoverAdmin != "" || *showVersion || *buildInfo || *schemaOnly { return errors.New("conflicting maintenance arguments") }
 ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM);defer stop()
 call,cancel:=context.WithTimeout(ctx,5*time.Minute);defer cancel()
 if e:=runMaintenance(call,*maintenanceAction,*database,*keyDir,*maintenanceSource,*maintenanceDestination,*maintenanceKind,*maintenanceConfirm);e!=nil {fmt.Fprintln(os.Stderr,e);return e};return nil
 }
 if *maintenanceSource!=""||*maintenanceDestination!=""||*maintenanceKind!="database"||*maintenanceConfirm{return errors.New("maintenance action required")}
 if *rotateVault || *checkVault {
		if e := privateVaultDatabase(*database); e != nil {
			return e
		}
		ctx := context.Background()
		s, e := func()(*store.Store,error){if *requireInitialized{return store.OpenExisting(ctx,*database)};return store.Open(ctx,*database)}()
		if e != nil {
			return e
		}
		defer s.Close()
		v, e := store.OpenVault(ctx, s, vault.NewKeyring(*keyDir), time.Now())
		if e != nil {
			return e
		}
		if *rotateVault {
			n, e := v.RotateKey(ctx, time.Now())
			if e != nil {
				return e
			}
			fmt.Printf("Active Vault key version: %d\n", n)
			return nil
		}
		st, e := v.Status(ctx)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(st)
	}
	if *buildInfo {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"version": version, "commit": commit, "build_date": buildDate, "os": runtime.GOOS, "arch": runtime.GOARCH, "database_schema": schema.Current, "release_format": 1})
	}
	if *showVersion {
		fmt.Println(version)
		return nil
	}
	if *schemaOnly {
		fmt.Println(schema.Current)
		return nil
	}
	if *bootstrap != "" || *recoverAdmin != "" {
		ctx := context.Background()
		username := *bootstrap
		if *recoverAdmin != "" {
			username = *recoverAdmin
		}
		if err := localAdminMode(ctx, *database, username, *recoverAdmin != "", *stdin, *minimum,*requireInitialized); err != nil {
			return err
		}
		fmt.Println("Administrator credentials provisioned locally.")
		return nil
	}
	traceHTTP,tracePipeline,err:=diagnostics.TraceOptions(os.Getenv("CONFLUX_TRACE_HTTP"),os.Getenv("CONFLUX_TRACE_PIPELINE"))
 if err!=nil{diagnostics.LogLifecycle("core","trace.config",false);return err}
 retention,err:=maintenance.ParseRetention(os.Getenv);if err!=nil{return err}
 placement, err := readDeploymentPlacement(os.Getenv, runtime.GOOS, os.Geteuid())
	if err != nil {
		return err
	}
	http3Preview := os.Getenv("CONFLUX_HTTP3_PREVIEW")
	http3UpstreamPreview := os.Getenv("CONFLUX_HTTP3_UPSTREAM_PREVIEW")
	if _, err := dataplane.ParseHTTP3UpstreamPreview(http3UpstreamPreview); err != nil { return fmt.Errorf("HTTP/3 upstream preview configuration invalid: %w",err) }
	if http3Preview != "" && placement.ingress {
		return errors.New("HTTP/3 preview requires embedded ingress")
	}
	ingress, err := management.NewIngress(*mode, *addr, *cert, *key, *trusted, *proxyHost)
	if err != nil {
		return err
	}
	if err := loopback(*probe); err != nil {
		return err
	}
	if (*cert == "") != (*key == "") {
		return errors.New("TLS certificate and key must be supplied together")
	}
	l, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	defer l.Close()
	pl, err := net.Listen("tcp", *probe)
	if err != nil {
		return err
	}
	defer pl.Close()
	// Validate TLS before any database migrations.
	var pair tls.Certificate
	if *cert != "" {
		pair, err = tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			return err
		}
	}
	agents,err:=openAgentListener(*agentAddr,*agentCert,*agentKey,*agentCA)
 if err!=nil{return err}
 protected := []netip.AddrPort{l.Addr().(*net.TCPAddr).AddrPort(), pl.Addr().(*net.TCPAddr).AddrPort()}
 if agents!=nil{defer agents.listener.Close();protected=append(protected,agents.listener.Addr().(*net.TCPAddr).AddrPort())}
	for i, a := range protected {
		protected[i] = netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
	}
	startup, cancelStartup := context.WithTimeout(context.Background(), 15*time.Second)
	var approved, excluded, writable []string
 if *softwareDeployment {if !*softwareAcquisition {cancelStartup();return errors.New("software deployment planning requires software acquisition")};if _,e:=software.CheckDeploymentHost();e!=nil{cancelStartup();return fmt.Errorf("software targets invalid: %w",e)};excluded=append(excluded,software.InstallRoot,software.TargetConfigDir,software.ActiveRoot,software.LifecycleKeyDir)}
	if *storageRoots != "" {
		for _, root := range strings.Split(*storageRoots, ",") {
			approved = append(approved, strings.TrimSpace(root))
		}
	}
	if *writableRoots != "" {
		for _, root := range strings.Split(*writableRoots, ",") {
			writable = append(writable, strings.TrimSpace(root))
		}
	}
	for _, p := range []string{*cert, *key,*agentCert,*agentKey,*agentCA} {
		if p != "" {
			absolute, e := filepath.Abs(p)
			if e != nil {
				cancelStartup()
				return e
			}
			excluded = append(excluded, absolute)
		}
	}
	if placement.workers {
		dir := filepath.Dir(placement.socket)
		info, e := os.Lstat(dir)
		if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			cancelStartup()
			return errors.New("worker runtime directory must exist with mode 0700")
		}
		excluded = append(excluded, dir)
	}
	var sshAddresses []netip.AddrPort
	if *sftpBinds != "" {
		for _, value := range strings.Split(*sftpBinds, ",") {
			addr, e := netip.ParseAddrPort(strings.TrimSpace(value))
			if e != nil {
				cancelStartup()
				return errors.New("invalid SFTP bind")
			}
			sshAddresses = append(sshAddresses, addr)
		}
	}
	var tcpAddresses []netip.AddrPort
 if *tcpBinds!=""{
  for _,value:=range strings.Split(*tcpBinds,","){raw:=strings.TrimSpace(value);a,e:=netip.ParseAddrPort(raw);if e!=nil||a.String()!=raw{cancelStartup();return errors.New("invalid TCP Proxy bind")};tcpAddresses=append(tcpAddresses,a)}
 }
 var udpAddresses []netip.AddrPort
 if *udpBinds!=""{
  for _,value:=range strings.Split(*udpBinds,","){raw:=strings.TrimSpace(value);a,e:=netip.ParseAddrPort(raw);if e!=nil||a.String()!=raw{cancelStartup();return errors.New("invalid UDP Relay bind")};udpAddresses=append(udpAddresses,a)}
 }
 var forwardAddresses []netip.AddrPort
 if *forwardBinds!=""{
  for _,value:=range strings.Split(*forwardBinds,","){raw:=strings.TrimSpace(value);a,e:=netip.ParseAddrPort(raw);if e!=nil||a.String()!=raw{cancelStartup();return errors.New("invalid Forward Proxy bind")};forwardAddresses=append(forwardAddresses,a)}
 }
 app, err := core.OpenWithForwardProxyMode(startup, *database, *keyDir, protected, approved, excluded, *fileServices, writable, sshAddresses,tcpAddresses,udpAddresses,forwardAddresses,*requireInitialized)
	cancelStartup()
	if err != nil {
		return err
	}
	shutdownStarted:=false
 defer func(){
  if !shutdownStarted{resultErr=errors.Join(resultErr,app.Close())}
  if resultErr==nil{diagnostics.LogLifecycle("core","stopped",true)}
 }()
 if err:=app.Store.SetRemoteReceiptRetention(retention.RemoteReceiptHours);err!=nil{return err}
 if err:=app.Orchestrator.Events.ConfigureRetention(retention.Events,retention.Traces);err!=nil{return err}
 if err:=app.Orchestrator.Events.ConfigureTracing(traceHTTP,tracePipeline);err!=nil{return err}
 if *softwareAcquisition {
  call,cancel:=context.WithTimeout(context.Background(),10*time.Second)
  app.SoftwareAcquisition,err=store.OpenAcquisitionManager(call,app.Store,app.Vault,filepath.Join(filepath.Dir(*database),"software-artifacts"))
  cancel()
  if err!=nil{return fmt.Errorf("software acquisition activation failed: %w",err)}
 }
	if placement.workers {
		call, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, err = app.OpenWorkerSupervisor(call, placement.socket)
		cancel()
		if err != nil {
			return fmt.Errorf("worker supervisor activation failed: %w", err)
		}
	}
	if err = app.Plane.EnableHTTP3Preview(http3Preview, udpAddresses); err != nil {
		return fmt.Errorf("HTTP/3 preview configuration invalid: %w", err)
	}
	if err = app.Plane.EnableHTTP3UpstreamPreview(http3UpstreamPreview); err != nil {return fmt.Errorf("HTTP/3 upstream preview configuration invalid: %w",err)}
	if placement.ingress {
		if err = app.EnableIndependentIngress(); err != nil {
			return fmt.Errorf("independent ingress activation failed: %w", err)
		}
	}
	human, err := management.NewHumanAuth(app.Store, *minimum)
	if err != nil {
		return err
	}
	human.AttachVault(app.Vault)
	human.AttachOrchestrator(app.Orchestrator)
 human.AttachProcessingBudget(app.Processing.ReservedBytes, processing.DefaultMemoryBudget)
 if agents!=nil{human.AttachRemoteAgentTrust(agents.roots,time.Now())}
	plane := app.Plane
	human.AttachServicePlane(plane)
	human.AttachStorageCheck(app.CheckStorage)
	human.AttachFileTransfers(app.Transfers)
 human.AttachSoftwareAcquisition(app.SoftwareAcquisition)
 if *softwareDeployment {call,cancel:=context.WithTimeout(context.Background(),10*time.Second);err=app.Store.EnableSoftwareDeployment(call);cancel();if err!=nil{return err};human.EnableSoftwareDeployment()}
	managementGate:=reliability.NewGate(reliability.ManagementRequests)
 managementServer := server(ingress.Wrap(human.LimitRequests(management.HandlerWithHumanSecurity(version, app.Health, app.Library.Catalog, app.Orchestrator.List, human, app.Orchestrator.Events),managementGate)))
 recoveryCtx,recoveryCancel:=context.WithTimeout(context.Background(),3*time.Second)
 err=app.StartRecovery(recoveryCtx,retention.CheckpointInterval);recoveryCancel();if err!=nil{return err}
 managementListener:=remoteagent.LimitListener(l,reliability.ManagementConnections)
	probeServer := server(management.ProbeHandler(version, app.Health))
	if *cert != "" {
		managementServer.TLSConfig.Certificates = []tls.Certificate{pair}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	planeCtx, stopPlane := context.WithCancel(ctx)
	planeDone := make(chan struct{})
	go func() { defer close(planeDone); plane.Run(planeCtx) }()
	done := make(chan error, 3)
 servers:=[]*http.Server{managementServer,probeServer}
 if agents!=nil{
  agentServer:=agents.server(app.Store);servers=append(servers,agentServer)
  go func(){done<-agentServer.ServeTLS(remoteagent.LimitListener(agents.listener,64),"","")}()
 }
	go func() {
		if *cert != "" {
			done <- managementServer.ServeTLS(managementListener, "", "")
		} else {
			done <- managementServer.Serve(managementListener)
		}
	}()
	go func() { done <- probeServer.Serve(pl) }()
	app.Orchestrator.Events.Record("core","","ready",true)
	var result error
	select {
	case result = <-done:
		if errors.Is(result, http.ErrServerClosed) {
			result = nil
		}
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), reliability.ShutdownBudget)
 defer cancel()
 shutdownStarted=true
 managementGate.CloseAdmission()
 stopPlane()
  // Run server and service admission shutdown concurrently under one deadline.
 closed:=make(chan error,len(servers)+1)
 for _,srv:=range servers{
  go func(srv *http.Server){e:=srv.Shutdown(shutdown);if e!=nil{_ =srv.Close()};closed<-e}(srv)
 }
 go func(){closed<-plane.Close(shutdown)}()
 drainErr:=app.BeginShutdown(shutdown)
 for i:=0;i<len(servers)+1;i++{
  select{case e:=<-closed:drainErr=errors.Join(drainErr,e)
  case <-shutdown.Done():return errors.Join(result,drainErr,shutdown.Err())}
 }
 drainErr=errors.Join(drainErr,reliability.Wait(shutdown,planeDone),managementGate.Wait(shutdown))
 if drainErr!=nil{return errors.Join(result,drainErr)}
 return errors.Join(result,app.CloseContext(shutdown))
}

func privateVaultDatabase(database string) error {
	for _, path := range []string{filepath.Dir(database), database} {
		info, e := os.Lstat(path)
		if e != nil {
			return e
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0077 != 0 {
			return errors.New("Vault database and directory must be private and owned by the invoking account")
		}
		if path == database && !info.Mode().IsRegular() || path != database && !info.IsDir() {
			return errors.New("invalid Vault database location")
		}
	}
	return nil
}
