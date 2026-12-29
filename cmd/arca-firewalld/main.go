package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/akam1o/arca-firewall/internal/daemon"
	"github.com/akam1o/arca-firewall/internal/dataplane"
)

var version = "dev"

func main() {
	socketPath := flag.String("socket", "/run/arca-firewall/arcafw.sock", "Unix socket path")
	configPath := flag.String("config", "/etc/arca-firewall/config.json", "committed configuration path")
	statePath := flag.String("state", "/var/lib/arca-firewall/state.json", "persistent state path")
	hookDir := flag.String("hooks-dir", "/run/arca-firewall", "directory for test fault-injection hooks")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("arca-firewalld", version)
		return
	}

	logger := log.New(os.Stderr, "arca-firewalld: ", log.LstdFlags)
	dp := dataplane.NewVPPDataPlane()
	engine, err := daemon.NewEngine(*configPath, *statePath, *hookDir, dp, logger)
	if err != nil {
		logger.Fatalf("initialize engine: %v", err)
	}
	ln, err := daemon.Serve(*socketPath, engine)
	if err != nil {
		logger.Fatalf("listen %s: %v", *socketPath, err)
	}
	logger.Printf("listening on %s", *socketPath)

	stopMonitor := make(chan struct{})
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				engine.CheckNATFailures()
			case <-stopMonitor:
				return
			}
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	close(stopMonitor)
	logger.Printf("shutting down")
	ln.Close()
	_ = os.Remove(*socketPath)
}
