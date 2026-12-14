//go:build windows

package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"lanshaper/internal/desktop"
	"lanshaper/internal/engine"
	"lanshaper/internal/pcap"
	"lanshaper/internal/server"
)

func registerConsoleCloseHandler(onClose func()) {
	k32 := syscall.NewLazyDLL("kernel32.dll")
	proc := k32.NewProc("SetConsoleCtrlHandler")
	if proc.Find() != nil {
		return
	}
	cb := syscall.NewCallback(func(ctrlType uint32) uintptr {
		onClose()
		return 0
	})
	_, _, _ = proc.Call(cb, 1)
}

func main() {
	addr := flag.String("addr", "", "listen address (defaults to 127.0.0.1:0 in desktop mode, 127.0.0.1:8090 in headless mode)")
	iface := flag.String("iface", "", "optional network adapter name, description, or IP substring")
	minimized := flag.Bool("minimized", false, "start minimized in the Windows System Tray")
	headless := flag.Bool("headless", false, "run without native desktop window or tray (for CLI/testing)")
	noMonitor := flag.Bool("no-monitor", false, "do not automatically monitor usage for all LAN devices on startup")
	noElevate := flag.Bool("no-elevate", false, "do not automatically prompt UAC elevation")
	flag.Parse()

	if !*headless {
		// If an Admin instance is already in the tray, wake it immediately with zero UAC prompt.
		if desktop.WakeRunningAdmin() {
			return
		}
		isAdmin := pcap.IsAdmin()
		if !isAdmin && !*noElevate {
			args := append([]string{}, os.Args[1:]...)
			args = append(args, "--no-elevate")
			if desktop.RelaunchAsAdmin(args) {
				return
			}
		}
		if !desktop.AcquireSingleInstance(pcap.IsAdmin()) {
			return
		}
	}

	listenAddr := *addr
	if listenAddr == "" {
		if *headless {
			listenAddr = "127.0.0.1:8090"
		} else {
			listenAddr = "127.0.0.1:0"
		}
	}

	exePath, err := os.Executable()
	configPath := "lanshaper-config.json"
	if err == nil {
		configPath = filepath.Join(filepath.Dir(exePath), "lanshaper-config.json")
	}

	eng := engine.Start(*iface, configPath, !*noMonitor)
	st := eng.Status()
	log.Printf("LanShaper starting (Admin=%v, Driver=%s, Adapter=%s, LocalIP=%s, Gateway=%s, Profile=%s, MonitorAll=%v)",
		st.IsAdmin, st.Driver.Name, st.AdapterName, st.LocalIP, st.GatewayIP, st.ActiveProfile, st.MonitoringAll)
	if st.StartupError != "" {
		log.Printf("Startup diagnostic: %s", st.StartupError)
	}

	srvHandler, err := server.New(eng)
	if err != nil {
		_ = eng.Close()
		log.Fatalf("Failed to initialize server: %v", err)
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		_ = eng.Close()
		log.Fatalf("Failed to listen on %s: %v", listenAddr, err)
	}

	httpSrv := &http.Server{
		Handler:           srvHandler.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	var closeOnce sync.Once
	done := make(chan struct{})
	shutdown := func() {
		closeOnce.Do(func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutCtx)
			_ = eng.Close()
			close(done)
		})
	}

	go func() {
		if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("HTTP server error: %v", err)
		}
	}()

	url := fmt.Sprintf("http://%s", ln.Addr().String())

	if *headless {
		registerConsoleCloseHandler(shutdown)
		log.Printf("Headless server listening at %s (press Ctrl+C to restore ARP and exit)", url)
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		select {
		case <-sigCh:
			shutdown()
		case <-done:
		}
		return
	}

	desktop.RunTrayApp(eng, url, *minimized, shutdown)
}
