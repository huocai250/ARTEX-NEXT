package next

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// MianshaMaxScanPorts bounds one endpoint-mediated TCP reachability scan.
// Scanning is a sequence of independent connect attempts, not a traffic-rate
// engine: callers choose the explicit port list and endpoints cap concurrency.
const MianshaMaxScanPorts = 256

// NormalizeMianshaScanHost accepts a single hostname or IP literal, but not a
// host:port pair or a range. Port selection is carried separately so an operator
// can never accidentally submit a CIDR or port string as a hostname.
func NormalizeMianshaScanHost(raw string) (string, error) {
	host := strings.TrimSpace(raw)
	if len(host) > 2 && host[0] == '[' && host[len(host)-1] == ']' {
		inner := host[1 : len(host)-1]
		ip := net.ParseIP(inner)
		if ip == nil {
			return "", fmt.Errorf("tcp_scan target must be one hostname or IP literal")
		}
		return ip.String(), nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	if host == "" || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return "", fmt.Errorf("tcp_scan target must be one hostname or IP literal")
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' {
			continue
		}
		return "", fmt.Errorf("tcp_scan target must be an ASCII hostname or IP literal")
	}
	return host, nil
}

func mianshaScanPortNumber(raw string) (int, bool) {
	if raw == "" || len(raw) > 5 {
		return 0, false
	}
	port := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		port = port*10 + int(c-'0')
	}
	return port, port >= 1 && port <= 65535
}

// ParseMianshaPortSpec parses comma-separated ports and inclusive ranges such
// as "22, 80, 8000-8010". Duplicates collapse; at most 256 unique ports are
// accepted. The returned list is sorted and becomes the canonical command form.
func ParseMianshaPortSpec(spec string) ([]int, error) {
	if strings.TrimSpace(spec) == "" || len(spec) > 2048 {
		return nil, fmt.Errorf("ports must be 1..2048 bytes of comma-separated ports or ranges")
	}
	seen := make(map[int]struct{})
	for _, token := range strings.Split(spec, ",") {
		token = strings.TrimSpace(token)
		parts := strings.Split(token, "-")
		if token == "" || len(parts) > 2 {
			return nil, fmt.Errorf("ports contains an empty or malformed entry")
		}
		start, ok := mianshaScanPortNumber(strings.TrimSpace(parts[0]))
		if !ok {
			return nil, fmt.Errorf("ports entries must use ports 1..65535")
		}
		end := start
		if len(parts) == 2 {
			var endOK bool
			end, endOK = mianshaScanPortNumber(strings.TrimSpace(parts[1]))
			if !endOK || end < start {
				return nil, fmt.Errorf("ports range must be ascending within 1..65535")
			}
			if end-start+1 > MianshaMaxScanPorts {
				return nil, fmt.Errorf("ports range exceeds %d unique ports", MianshaMaxScanPorts)
			}
		}
		for port := start; port <= end; port++ {
			seen[port] = struct{}{}
			if len(seen) > MianshaMaxScanPorts {
				return nil, fmt.Errorf("ports exceeds %d unique ports", MianshaMaxScanPorts)
			}
		}
	}
	ports := make([]int, 0, len(seen))
	for port := range seen {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	return ports, nil
}

func FormatMianshaPortSpec(ports []int) string {
	parts := make([]string, 0, len(ports))
	for _, port := range ports {
		parts = append(parts, strconv.Itoa(port))
	}
	return strings.Join(parts, ",")
}
