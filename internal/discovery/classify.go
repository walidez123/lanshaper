package discovery

import (
	"strings"
)

// ClassifyDevice determines a normalized device category ("Phone", "PC", "TV", "Router", "Console", "Printer", "IoT", "Tablet", "Device")
// and a clean human-readable modelDisplay string from all available signals.
func ClassifyDevice(rec HostRecord) (deviceType, modelDisplay string) {
	combined := strings.ToLower(strings.Join([]string{
		rec.Model,
		rec.FriendlyName,
		rec.DHCPHostname,
		rec.DHCPVendorClass,
		rec.Hostname,
		rec.ServiceHint,
		rec.DeviceTypeURI,
		rec.ServerHeader,
		rec.Vendor,
	}, " "))

	// 1. Determine DeviceType
	switch {
	case rec.IsGateway:
		deviceType = "Router"
	case rec.IsHost:
		deviceType = "PC"
	case containsAny(combined, "smart tv", "smarttv", "tizen", "webos", "bravia", "chromecast", "android tv", "androidtv", "google tv", "roku", "firetv", "fire tv", "mediarenderer", "hisense", "tcl"):
		deviceType = "TV"
	case containsAny(combined, "playstation", "ps4", "ps5", "xbox", "nintendo", "switch"):
		deviceType = "Console"
	case containsAny(combined, "printer", "ipp", "epson", "canon", "brother", "laserjet", "deskjet"):
		deviceType = "Printer"
	case containsAny(combined, "ipad", "galaxy-tab", "galaxy tab", "tablet", "tab-"):
		deviceType = "Tablet"
	case containsAny(combined,
		"iphone", "galaxy", "sm-", "samsung", "vivo", "iqoo", "oppo", "cph", "realme", "rmx",
		"redmi", "poco", "xiaomi", "oneplus", "pixel", "infinix", "tecno", "honor",
		"motorola", "moto-", "nokia", "android-dhcp", "android", "apple device",
	):
		deviceType = "Phone"
	case containsAny(combined, "desktop-", "laptop-", "win-", "macbook", "imac", "msft 5.0", "windows"):
		deviceType = "PC"
	case containsAny(combined, "espressif", "tuya", "shelly", "raspberry", "esp_", "esp-"):
		deviceType = "IoT"
	default:
		switch rec.Vendor {
		case "Apple", "Samsung", "Xiaomi", "Vivo", "OPPO", "Realme", "OnePlus", "Honor", "Motorola", "Nokia", "Transsion (Infinix/Tecno)":
			deviceType = "Phone"
		case "Giga-Byte", "Micro-Star (MSI)", "Dell", "HP", "Lenovo", "ASUS", "Intel", "Realtek":
			deviceType = "PC"
		case "Sony PlayStation", "Nintendo":
			deviceType = "Console"
		case "Espressif IoT", "Raspberry Pi":
			deviceType = "IoT"
		default:
			deviceType = "Device"
		}
	}

	// 2. Determine best Model / Display Name
	switch {
	case rec.Model != "":
		modelDisplay = rec.Model
		if rec.Vendor != "" && rec.Vendor != "Randomized MAC" && rec.Vendor != "Unknown Vendor" &&
			!strings.Contains(strings.ToLower(rec.Model), strings.ToLower(rec.Vendor)) {
			modelDisplay = rec.Vendor + " " + rec.Model
		}
	case rec.FriendlyName != "" && !rec.IsHost && !rec.IsGateway:
		modelDisplay = rec.FriendlyName
	case rec.DHCPHostname != "":
		modelDisplay = prettifyHostname(rec.DHCPHostname, rec.Vendor)
	case rec.Hostname != "" && rec.Hostname != "This PC" && rec.Hostname != "Router / Gateway":
		modelDisplay = prettifyHostname(rec.Hostname, rec.Vendor)
	case strings.Contains(strings.ToLower(rec.DHCPVendorClass), "android-dhcp"):
		if rec.Vendor != "" && rec.Vendor != "Randomized MAC" && rec.Vendor != "Unknown Vendor" {
			modelDisplay = rec.Vendor + " Android " + deviceType
		} else {
			modelDisplay = "Android " + deviceType
		}
	case strings.Contains(strings.ToLower(rec.DHCPVendorClass), "msft"):
		modelDisplay = "Windows PC"
	case rec.ServiceHint != "":
		modelDisplay = rec.ServiceHint
	case rec.Vendor != "" && rec.Vendor != "Randomized MAC" && rec.Vendor != "Unknown Vendor":
		if deviceType != "Device" {
			modelDisplay = rec.Vendor + " " + deviceType
		} else {
			modelDisplay = rec.Vendor
		}
	case rec.Vendor == "Randomized MAC":
		if deviceType != "Device" {
			modelDisplay = "Randomized " + deviceType
		} else {
			modelDisplay = "Randomized MAC"
		}
	default:
		modelDisplay = "Unknown Device"
	}

	return deviceType, strings.TrimSpace(modelDisplay)
}

func prettifyHostname(raw, vendor string) string {
	clean := strings.TrimSuffix(strings.TrimSpace(raw), ".local")
	clean = strings.ReplaceAll(clean, "_", " ")
	clean = strings.ReplaceAll(clean, "-", " ")
	low := strings.ToLower(clean)

	switch {
	case strings.HasPrefix(low, "galaxy ") && !strings.Contains(low, "samsung"):
		return "Samsung " + clean
	case strings.HasPrefix(low, "sm ") && !strings.Contains(low, "samsung"):
		return "Samsung " + clean
	case strings.HasPrefix(low, "vivo "):
		return "Vivo " + strings.TrimSpace(clean[5:])
	case strings.HasPrefix(low, "redmi ") || strings.HasPrefix(low, "poco "):
		return "Xiaomi " + clean
	case strings.HasPrefix(low, "iphone") || strings.HasPrefix(low, "ipad"):
		return "Apple " + clean
	case vendor != "" && vendor != "Randomized MAC" && vendor != "Unknown Vendor" &&
		!strings.Contains(low, strings.ToLower(vendor)):
		return vendor + " " + clean
	default:
		return clean
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
