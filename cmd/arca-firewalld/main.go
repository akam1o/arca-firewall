package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/akam1o/arca-firewall/internal/buildinfo"
	"github.com/akam1o/arca-firewall/internal/daemon"
	"github.com/akam1o/arca-firewall/internal/dataplane"
	"github.com/akam1o/arca-firewall/internal/gnmi"
	"github.com/akam1o/arca-firewall/internal/grpcapi"
	"github.com/akam1o/arca-firewall/internal/ha"
	"github.com/akam1o/arca-firewall/internal/netconf"
	"github.com/akam1o/arca-firewall/internal/restapi"
	"github.com/akam1o/arca-firewall/internal/suricata"
	"github.com/akam1o/arca-firewall/internal/webui"
)

var version = "dev"

// commit is set by the linker; without it the revision that the Go toolchain
// recorded is used.
var commit = ""

func main() {
	socketPath := flag.String("socket", "/run/arca-firewall/arcafw.sock", "Unix socket path")
	configPath := flag.String("config", "/etc/arca-firewall/config.json", "committed configuration path")
	statePath := flag.String("state", "/var/lib/arca-firewall/state.json", "persistent state path")
	rescuePath := flag.String("rescue", "/var/lib/arca-firewall/rescue.json", "rescue configuration path")
	flag.String("hooks-dir", "", "deprecated: ignored")
	metricsAddr := flag.String("metrics-addr", "127.0.0.1:9101", "Prometheus metrics HTTP listen address (empty disables)")
	netconfAddr := flag.String("netconf-addr", "127.0.0.1:830", "NETCONF over SSH listen address (empty disables)")
	netconfHostKey := flag.String("netconf-host-key", "/var/lib/arca-firewall/ssh_host_ed25519_key", "NETCONF SSH host key path")
	netconfAuthorizedKeys := flag.String("netconf-authorized-keys", "/etc/arca-firewall/netconf_authorized_keys", "NETCONF SSH authorized keys file (principals=\"<user>\" binds a key to a user name; other keys log in as netconf)")
	netconfPassword := flag.String("netconf-password", os.Getenv("ARCA_NETCONF_PASSWORD"), "NETCONF SSH password, logs in as user netconf only (prefer authorized keys)")
	grpcAddr := flag.String("grpc-addr", os.Getenv("ARCA_GRPC_ADDR"), "gRPC API listen address (empty disables)")
	grpcTLSCert := flag.String("grpc-tls-cert", os.Getenv("ARCA_GRPC_TLS_CERT"), "gRPC API TLS certificate path (required unless the address is loopback)")
	grpcTLSKey := flag.String("grpc-tls-key", os.Getenv("ARCA_GRPC_TLS_KEY"), "gRPC API TLS private key path")
	gnmiAddr := flag.String("gnmi-addr", os.Getenv("ARCA_GNMI_ADDR"), "gNMI API listen address (empty disables)")
	gnmiTLSCert := flag.String("gnmi-tls-cert", os.Getenv("ARCA_GNMI_TLS_CERT"), "gNMI API TLS certificate path (required unless the address is loopback)")
	gnmiTLSKey := flag.String("gnmi-tls-key", os.Getenv("ARCA_GNMI_TLS_KEY"), "gNMI API TLS private key path")
	webAddr := flag.String("web-addr", "", "Web UI HTTPS listen address (empty disables)")
	webTLSCert := flag.String("web-tls-cert", "/etc/arca-firewall/web-tls.crt", "Web UI TLS certificate path")
	webTLSKey := flag.String("web-tls-key", "/etc/arca-firewall/web-tls.key", "Web UI TLS private key path")
	webUsers := flag.String("web-users", "/etc/arca-firewall/web_users", "Web UI users file (username:<bcrypt hash>; legacy username:password and username:sha256:<hex> are read with a warning)")
	restAddr := flag.String("rest-addr", "", "REST API HTTPS listen address (empty disables)")
	restTLSCert := flag.String("rest-tls-cert", "/etc/arca-firewall/web-tls.crt", "REST API TLS certificate path")
	restTLSKey := flag.String("rest-tls-key", "/etc/arca-firewall/web-tls.key", "REST API TLS private key path")
	restUsers := flag.String("rest-users", "/etc/arca-firewall/web_users", "REST API users file (username:<bcrypt hash>; legacy username:password and username:sha256:<hex> are read with a warning)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("arca-firewalld", version)
		return
	}

	logger := log.New(os.Stderr, "arca-firewalld: ", log.LstdFlags)
	dp := dataplane.NewVPPDataPlane()
	defer dp.Close()
	engine, err := daemon.NewEngine(*configPath, *statePath, dp, logger)
	if err != nil {
		logger.Fatalf("initialize engine: %v", err)
	}
	engine.Version = version
	engine.BuildCommit = buildinfo.Commit(commit)
	if *rescuePath != "" {
		engine.RescuePath = *rescuePath
	}
	haCfgForPaths := ha.ConfigFromEnv()
	engine.IfacesConfPath = haCfgForPaths.IfacesConf
	defer engine.Close()

	haCfg := ha.ConfigFromEnv()
	var haMgr *ha.Manager
	if !haCfg.Enabled {
		if err := engine.SetLease(-1); err != nil {
			logger.Printf("warning: disable HA lease enforcement: %v", err)
		}
	} else {
		ifaces := &ha.VPPInterfaceController{ConfPath: haCfg.IfacesConf}
		haMgr = ha.NewManager(haCfg, engine, ifaces, logger)
		engine.HAStatus = haMgr.Status
		engine.HASyncState = haMgr.SyncState
		if err := haMgr.Start(); err != nil {
			logger.Fatalf("start HA: %v", err)
		}
	}

	ln, err := daemon.Serve(*socketPath, engine)
	if err != nil {
		logger.Fatalf("listen %s: %v", *socketPath, err)
	}
	logger.Printf("listening on %s", *socketPath)

	var netconfServer *netconf.Server
	if *netconfAddr != "" {
		netconfServer = netconf.NewServer(netconf.Config{
			Addr:               *netconfAddr,
			HostKeyPath:        *netconfHostKey,
			AuthorizedKeysPath: *netconfAuthorizedKeys,
			Password:           *netconfPassword,
		}, engine, logger)
		if err := netconfServer.Start(); err != nil {
			logger.Fatalf("start netconf: %v", err)
		}
		logger.Printf("netconf listening on %s", netconfServer.Addr())
	}

	var grpcServer *grpcapi.Server
	if *grpcAddr != "" {
		grpcServer = grpcapi.NewServer(*grpcAddr, engine, logger)
		grpcServer.SetAuthService(engine.AuthService())
		grpcServer.SetTLS(*grpcTLSCert, *grpcTLSKey)
		if err := grpcServer.Start(); err != nil {
			logger.Fatalf("start gRPC API: %v", err)
		}
	}

	var gnmiServer *gnmi.Server
	if *gnmiAddr != "" {
		gnmiServer = gnmi.NewServer(*gnmiAddr, engine, logger)
		gnmiServer.SetAuthService(engine.AuthService())
		gnmiServer.SetTLS(*gnmiTLSCert, *gnmiTLSKey)
		if err := gnmiServer.Start(); err != nil {
			logger.Fatalf("start gNMI API: %v", err)
		}
	}

	var webServer *webui.Server
	if *webAddr != "" {
		users, err := webui.LoadUsers(*webUsers)
		if err != nil {
			if engine.AuthService().Configured() {
				logger.Printf("Web UI users file not loaded, local users are disabled: %v", err)
				users = nil
			} else {
				logger.Fatalf("load web users: %v", err)
			}
		}
		webServer = webui.NewServer(*webAddr, *webTLSCert, *webTLSKey, users, engine, logger)
		webServer.SetAuthService(engine.AuthService())
		if err := webServer.Start(); err != nil {
			logger.Fatalf("start Web UI: %v", err)
		}
	}

	var restServer *restapi.Server
	if *restAddr != "" {
		users, err := webui.LoadUsers(*restUsers)
		if err != nil {
			if engine.AuthService().Configured() {
				logger.Printf("REST API users file not loaded, local users are disabled: %v", err)
				users = nil
			} else {
				logger.Fatalf("load REST API users: %v", err)
			}
		}
		restServer = restapi.NewServer(*restAddr, *restTLSCert, *restTLSKey, users, engine, logger)
		restServer.SetAuthService(engine.AuthService())
		if err := restServer.Start(); err != nil {
			logger.Fatalf("start REST API: %v", err)
		}
	}

	engine.AddPKIReloader("web", func() error {
		if webServer == nil {
			return nil
		}
		return webServer.ReloadTLS()
	})
	engine.AddPKIReloader("rest", func() error {
		if restServer == nil {
			return nil
		}
		return restServer.ReloadTLS()
	})

	var metricsServer *http.Server
	if *metricsAddr != "" {
		mux := http.NewServeMux()
		mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
			text, err := engine.Metrics()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			_, _ = w.Write([]byte(text))
		})
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("ok\n"))
		})
		metricsServer = &http.Server{
			Addr:              *metricsAddr,
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		go func() {
			logger.Printf("metrics listening on %s", *metricsAddr)
			if err := metricsServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				logger.Printf("metrics server: %v", err)
			}
		}()
	}

	suricataWatcher := suricata.NewWatcher(engine, logger)
	suricataWatcher.Start()

	stopMonitor := make(chan struct{})
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		ticks := 0
		for {
			select {
			case <-ticker.C:
				ticks++
				engine.CheckNATFailures()
				engine.PollEvents()
				engine.ExpireSuricataBlocks()
				engine.PollThreatFeeds()
				engine.PollWAN()
				engine.PollRouting()
				engine.ExportTelemetry()
				if ticks%5 == 0 {
					engine.RefreshDynamic()
					engine.RecoverInterfaces()
					engine.PollPKI()
				}
			case <-stopMonitor:
				return
			}
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	close(stopMonitor)
	suricataWatcher.Stop()
	logger.Printf("shutting down")
	if haMgr != nil {
		haMgr.Stop()
	}
	if netconfServer != nil {
		_ = netconfServer.Close()
	}
	if grpcServer != nil {
		_ = grpcServer.Close()
	}
	if gnmiServer != nil {
		_ = gnmiServer.Close()
	}
	if webServer != nil {
		_ = webServer.Close()
	}
	if restServer != nil {
		_ = restServer.Close()
	}
	if metricsServer != nil {
		_ = metricsServer.Close()
	}
	ln.Close()
	_ = os.Remove(*socketPath)
}
