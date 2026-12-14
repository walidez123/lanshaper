package discovery

import (
	"bufio"
	"context"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"lanshaper/internal/packet"
)

// SSDPInfo describes UPnP device metadata discovered via SSDP M-SEARCH.
type SSDPInfo struct {
	IP            packet.IPv4
	Manufacturer  string
	ModelName     string
	FriendlyName  string
	DeviceTypeURI string
	ServerHeader  string
}

const ssdpSearchReq = "M-SEARCH * HTTP/1.1\r\n" +
	"HOST: 239.255.255.250:1900\r\n" +
	"MAN: \"ssdp:discover\"\r\n" +
	"MX: 2\r\n" +
	"ST: ssdp:all\r\n\r\n"

// ProbeSSDP sends an SSDP M-SEARCH multicast discovery packet and fetches matching local UPnP descriptions.
func ProbeSSDP(ctx context.Context, onResult func(SSDPInfo)) {
	if onResult == nil {
		return
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return
	}
	defer conn.Close()

	dst := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	_, _ = conn.WriteToUDP([]byte(ssdpSearchReq), dst)

	deadline := time.Now().Add(2200 * time.Millisecond)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetReadDeadline(deadline)

	seenLocations := make(map[string]bool)
	var wg sync.WaitGroup
	buf := make([]byte, 4096)

	for {
		if ctx.Err() != nil {
			break
		}
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		if src == nil {
			continue
		}
		v4 := src.IP.To4()
		if v4 == nil {
			continue
		}
		var ip packet.IPv4
		copy(ip[:], v4)

		location, serverHdr := parseSSDPHeaders(string(buf[:n]))
		if serverHdr != "" {
			onResult(SSDPInfo{IP: ip, ServerHeader: serverHdr})
		}
		if location == "" || seenLocations[location] {
			continue
		}
		seenLocations[location] = true

		u, err := url.Parse(location)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		// Security guard: only fetch description XML from the exact responder IP on the LAN.
		if u.Hostname() != ip.String() {
			continue
		}

		wg.Add(1)
		go func(targetIP packet.IPv4, locURL, srv string) {
			defer wg.Done()
			mfg, model, friendly, devType := fetchUPnPXML(ctx, locURL)
			if mfg != "" || model != "" || friendly != "" || devType != "" {
				onResult(SSDPInfo{
					IP:            targetIP,
					Manufacturer:  mfg,
					ModelName:     model,
					FriendlyName:  friendly,
					DeviceTypeURI: devType,
					ServerHeader:  srv,
				})
			}
		}(ip, location, serverHdr)
	}

	wg.Wait()
}

func parseSSDPHeaders(raw string) (location, server string) {
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := sc.Text()
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(k)) {
		case "LOCATION":
			location = strings.TrimSpace(v)
		case "SERVER":
			server = strings.TrimSpace(v)
		}
	}
	return location, server
}

func fetchUPnPXML(ctx context.Context, locURL string) (manufacturer, modelName, friendlyName, deviceType string) {
	reqCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, locURL, nil)
	if err != nil {
		return "", "", "", ""
	}
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", "", ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", "", ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", "", "", ""
	}
	return ParseUPnPXML(body)
}

type upnpRoot struct {
	Device struct {
		DeviceType   string `xml:"deviceType"`
		FriendlyName string `xml:"friendlyName"`
		Manufacturer string `xml:"manufacturer"`
		ModelName    string `xml:"modelName"`
	} `xml:"device"`
}

// ParseUPnPXML extracts device metadata from a UPnP root XML description.
func ParseUPnPXML(xmlData []byte) (manufacturer, modelName, friendlyName, deviceType string) {
	var root upnpRoot
	if err := xml.Unmarshal(xmlData, &root); err != nil {
		return "", "", "", ""
	}
	return strings.TrimSpace(root.Device.Manufacturer),
		strings.TrimSpace(root.Device.ModelName),
		strings.TrimSpace(root.Device.FriendlyName),
		strings.TrimSpace(root.Device.DeviceType)
}
