# LanShaper

A lightweight, native 64-bit Windows 10/11 LAN bandwidth monitor, device identifier, and per-MAC speed controller written in Go (`CGO_ENABLED=0`) — built as a modern replacement for legacy 2007 tools like SelfishNet.

## Features

- **Native Dark-Mode Desktop App & System Tray**
  - Runs as a single ~8 MB `windowsgui` executable with **no terminal window** and **no external browser tab**.
  - Embeds Windows 11's built-in **Edge WebView2** runtime on an ephemeral local loopback port (`127.0.0.1:0`).
  - Closing the window (`X`) **unloads WebView2 completely** and keeps the engine running silently in the Windows System Tray (~15 MB background RAM).
  - Automatic UAC elevation on launch, single-instance wake from tray, and 1-click **Start with Windows** (`--minimized`) via elevated Windows Task Scheduler.
- **Smooth Token-Bucket Bandwidth Shaping**
  - Independent per-device **Download** and **Upload** speed caps (`KB/s`) with quick presets and one-click **Block / Unblock**.
  - Bounded 64-packet queues with clean tail-drop instead of UI freezes or stalled sockets.
  - **Monitor All** passthrough mode to track live `KB/s` and session totals (`KB`/`MB`/`GB`) for every LAN device without throttling, plus host NIC accounting (`GetIfEntry`) for `This PC`.
- **Saved Profiles & Per-MAC Auto-Apply**
  - Ships with `Default`, `Gaming`, and `Night` profiles plus custom profiles persisted in `lanshaper-config.json`.
  - Speed caps and blocks auto-save by MAC address into the active profile and automatically re-apply on startup, profile switch, or device reconnect.
- **Automatic Device Identification**
  - Combines **passive DHCP Option 12/60 sniffing**, **active & passive mDNS**, **SSDP / UPnP**, **NetBIOS**, and an **OUI vendor table** to classify devices (`Phone`, `Tablet`, `PC`, `TV`, `Router`, `Console`, `Printer`, `IoT`) and extract model names.
- **Guaranteed ARP Restoration**
  - Only redirects traffic for actively managed devices (never spoofs the host PC or gateway).
  - Sends 5 restorative ARP bursts whenever a rule is cleared, **Restore All** is clicked, Windows shuts down (`WM_ENDSESSION`), or the app exits from the System Tray.

---

## Architecture

```mermaid
flowchart TD
    EXE["lanshaper.exe (windowsgui, CGO_ENABLED=0)"]
    EXE --> Tray["Win32 System Tray + Single-Instance Lock\ninternal/desktop"]
    EXE --> WV["On-Demand Edge WebView2 Window\ninternal/desktop"]
    WV <--> API["Localhost HTTP + SSE API\ninternal/server"]
    API <--> Engine["Traffic Coordinator & Profiles\ninternal/engine"]
    Engine --> Disc["ARP / DHCP / mDNS / SSDP / NetBIOS / OUI\ninternal/discovery"]
    Engine --> Spoof["Targeted ARP Spoofer & Restorer\ninternal/arp"]
    Engine --> Fwd["Token-Bucket Shaper & L2 Forwarder\ninternal/shaper"]
    Disc & Spoof & Fwd --> Pcap["Pure-Go Npcap / WinPcap Bindings\ninternal/pcap"]
```

### Project Layout

| Path | Purpose |
| :--- | :--- |
| `cmd/lanshaper/` | Application entrypoint, CLI flags, UAC elevation & headless/tray wiring |
| `internal/packet/` | Zero-allocation Ethernet, ARP, and IPv4 frame encoding/decoding & L2 MAC rewriting |
| `internal/pcap/` | Pure-Go `wpcap.dll` (Npcap preferred, WinPcap fallback) & Windows IP Helper (`iphlpapi.dll`) bindings |
| `internal/shaper/` | Per-device `TokenBucket` pacing & bounded-queue `Forwarder` |
| `internal/arp/` | Targeted ARP redirection and 5-burst graceful ARP restoration |
| `internal/discovery/` | Subnet ARP sweep, DHCP/mDNS/SSDP/NetBIOS resolvers, OUI table, device classifier, and JSON profile store |
| `internal/engine/` | Lifecycle coordinator, profile reconciliation, `This PC` NIC octet delta accounting, and logon Task Scheduler helper |
| `internal/server/` | Embedded web dashboard (`//go:embed web/*`) and REST + 1 Hz SSE API |
| `internal/desktop/` | In-memory icon generator, on-demand WebView2 host, Win32 System Tray menu, and UAC relauncher |

---

## Prerequisites

- **OS:** Windows 10 / Windows 11 (64-bit)
- **Packet Driver:** [Npcap](https://npcap.com) installed (recommended over legacy WinPcap 4.1.3)
- **WebView2 Runtime:** Built into Windows 11 (and most Windows 10 installations)
- **To Build from Source:** [Go 1.24+](https://go.dev/dl/) (no C compiler / CGO required)

---

## Build & Run

```powershell
# 1. Run static analysis & unit tests
go vet ./...
go test -count=1 -v ./...

# 2. Build stripped terminal-free desktop executable (zero CGO)
go build -ldflags="-s -w -H=windowsgui" -o lanshaper.exe ./cmd/lanshaper
```

Launch `lanshaper.exe` (accept the UAC Administrator prompt). The dashboard window opens automatically and places an **LS** icon in your System Tray.

### CLI Flags

| Flag | Description |
| :--- | :--- |
| `--minimized` | Start hidden directly in the System Tray (used by **Start with Windows**) |
| `--headless` | Run without native window/tray (prints loopback URL to console) |
| `--addr <host:port>` | Custom listen address (defaults to `127.0.0.1:0` in desktop mode, `127.0.0.1:8090` in `--headless` mode) |
| `--iface <substr>` | Select a specific adapter by name, description, or IP substring |
| `--no-monitor` | Disable automatic `Monitor All` passthrough on startup |
| `--no-elevate` | Skip automatic UAC elevation prompt |

---

## Notes & Limitations

- **IPv4 Only:** ARP-based traffic shaping operates on IPv4 traffic; IPv6 flows on dual-stack networks bypass IPv4 ARP redirection.
- **Randomized MAC Addresses:** Modern phones generate one consistent randomized MAC per Wi-Fi SSID (changing only if you *Forget* the network). If a phone connected before LanShaper started, toggling Wi-Fi off/on once lets LanShaper capture its DHCP Option 12/60 model info and save it permanently.
- **Gigabit NIC Offloads (LSO/TSO):** If a capped device sees choppy throughput on high-speed Ethernet, try disabling **Large Send Offload v2 (IPv4)** in your adapter's Advanced properties.
- **Responsible Use:** Intended only for managing devices on networks you own or have explicit permission to administer.

## License

[MIT](./LICENSE)
