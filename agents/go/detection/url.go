package detection

import (
	"encoding/binary"
	"net"
	"net/url"
	"strconv"
	"strings"
)

const (
	URLInternal    = "internal"
	URLDestination = "destination"
)

var (
	internalHostNames = map[string]bool{
		"localhost":                true,
		"metadata":                 true,
		"metadata.google.internal": true,
		"instance-data":            true,
	}
	_, cgnatNet, _  = net.ParseCIDR("100.64.0.0/10")  // RFC 6598 shared space (incl. cloud metadata 100.100.100.200)
	_, nat64Net, _  = net.ParseCIDR("64:ff9b::/96")   // RFC 6052 IPv4-embedded IPv6
	_, sixToFour, _ = net.ParseCIDR("2002::/16")      // RFC 3056 6to4 IPv6
	_, teredoNet, _ = net.ParseCIDR("2001:0000::/32") // RFC 4380 Teredo IPv6
)

// URLRank returns severity ordering for SSRF fetch verdicts.
func URLRank(verdict string) int {
	switch verdict {
	case URLDestination:
		return 2
	case URLInternal:
		return 4
	default:
		return 0
	}
}

// URLHasMeta reports whether value contains URL scheme/authority delimiters.
func URLHasMeta(value string) bool {
	return strings.Contains(value, "://") ||
		strings.HasPrefix(value, "//") ||
		strings.HasPrefix(value, "/\\") ||
		strings.HasPrefix(value, "\\\\")
}

// IsInternalIP checks whether ip is loopback, private (RFC1918/ULA), link-local (AWS/GCP metadata),
// CGNAT (100.64/10), multicast, unspecified, or IPv6-embedded internal (IPv4-mapped, NAT64, 6to4, Teredo).
func IsInternalIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		return isInternalIPv4(ip4)
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return false
	}
	// IPv6 NAT64 (64:ff9b::/96): last 4 bytes are embedded IPv4.
	if nat64Net.Contains(ip16) {
		return isInternalIPv4(net.IP(ip16[12:16]))
	}
	// IPv6 6to4 (2002::/16): bytes 2..5 are embedded IPv4.
	if sixToFour.Contains(ip16) {
		if isInternalIPv4(net.IP(ip16[2:6])) {
			return true
		}
	}
	// IPv6 Teredo (2001:0000::/32): bytes 4..7 are server IPv4, bytes 12..15 are bitwise-inverted client IPv4.
	if teredoNet.Contains(ip16) {
		serverIP := net.IP(ip16[4:8])
		clientIP := net.IP{^ip16[12], ^ip16[13], ^ip16[14], ^ip16[15]}
		if isInternalIPv4(serverIP) || isInternalIPv4(clientIP) {
			return true
		}
	}
	return ip16.IsLoopback() ||
		ip16.IsPrivate() ||
		ip16.IsLinkLocalUnicast() ||
		ip16.IsLinkLocalMulticast() ||
		ip16.IsMulticast() ||
		ip16.IsUnspecified() ||
		ip16.IsInterfaceLocalMulticast()
}

func isInternalIPv4(ip4 net.IP) bool {
	if len(ip4) != 4 {
		ip4 = ip4.To4()
		if ip4 == nil {
			return false
		}
	}
	if ip4[0] == 0 {
		return true // 0.0.0.0/8 ("this host on this network")
	}
	if cgnatNet.Contains(ip4) {
		return true
	}
	// Reserved / benchmark / documentation / future-use ranges: 192.0.0.0/24, 198.18.0.0/15, 240.0.0.0/4
	if ip4[0] >= 240 {
		return true
	}
	return ip4.IsLoopback() ||
		ip4.IsPrivate() ||
		ip4.IsLinkLocalUnicast() ||
		ip4.IsLinkLocalMulticast() ||
		ip4.IsMulticast() ||
		ip4.IsUnspecified()
}

// ParseLegacyIPv4 parses inet_aton forms such as 127.1, 0177.0.0.1, 0x7f.1, or 2130706433.
func ParseLegacyIPv4(host string) net.IP {
	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return nil
	}
	nums := make([]uint64, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			return nil
		}
		var val uint64
		var err error
		switch {
		case strings.HasPrefix(p, "0x") || strings.HasPrefix(p, "0X"):
			val, err = strconv.ParseUint(p[2:], 16, 64)
		case len(p) > 1 && p[0] == '0':
			for i := 0; i < len(p); i++ {
				if p[i] < '0' || p[i] > '7' {
					return nil
				}
			}
			val, err = strconv.ParseUint(p, 8, 64)
		default:
			val, err = strconv.ParseUint(p, 10, 64)
		}
		if err != nil {
			return nil
		}
		nums = append(nums, val)
	}
	for i := 0; i < len(nums)-1; i++ {
		if nums[i] > 0xFF {
			return nil
		}
	}
	shift := uint(8 * (4 - len(nums)))
	if nums[len(nums)-1] >= (uint64(1) << (8 + shift)) {
		return nil
	}
	combined := uint32(nums[len(nums)-1])
	for i := 0; i < len(nums)-1; i++ {
		combined |= uint32(nums[i]) << uint(8*(3-i))
	}
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], combined)
	return net.IP(out[:])
}

// IsInternalHost reports whether host names or resolves syntactically to an internal/metadata address.
func IsInternalHost(host string) bool {
	h := strings.ToLower(strings.TrimRight(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if h == "" {
		return false
	}
	// Strip IPv6 zone identifier (e.g. fe80::1%eth0)
	if pct := strings.IndexByte(h, '%'); pct >= 0 {
		h = h[:pct]
	}
	if internalHostNames[h] ||
		strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".internal") ||
		strings.HasSuffix(h, ".local") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return IsInternalIP(ip)
	}
	if legacy := ParseLegacyIPv4(h); legacy != nil {
		return IsInternalIP(legacy)
	}
	return false
}

func hostSpan(target string, parsed *url.URL) (int, int, bool) {
	if parsed.Host == "" {
		return 0, 0, false
	}
	searchFrom := 0
	if sep := strings.Index(target, "://"); sep >= 0 {
		searchFrom = sep + 3
	} else if strings.HasPrefix(target, "//") {
		searchFrom = 2
	}
	netloc := parsed.Host
	if parsed.User != nil {
		netloc = parsed.User.String() + "@" + parsed.Host
	}
	netlocStart := strings.Index(target[searchFrom:], netloc)
	if netlocStart < 0 {
		// Fall back to locating parsed.Host directly after scheme.
		idx := strings.Index(target[searchFrom:], parsed.Host)
		if idx < 0 {
			return 0, 0, false
		}
		hostStart := searchFrom + idx
		return hostStart, hostStart + hostOnlyLen(parsed.Host), true
	}
	netlocStart += searchFrom
	hostOffset := 0
	if at := strings.LastIndexByte(netloc, '@'); at >= 0 {
		hostOffset = at + 1
	}
	hostport := netloc[hostOffset:]
	start := netlocStart + hostOffset
	return start, start + hostOnlyLen(hostport), true
}

func hostOnlyLen(hostport string) int {
	if strings.HasPrefix(hostport, "[") {
		if closeIdx := strings.IndexByte(hostport, ']'); closeIdx >= 0 {
			return closeIdx + 1
		}
		return len(hostport)
	}
	if colon := strings.IndexByte(hostport, ':'); colon >= 0 {
		return colon
	}
	return len(hostport)
}

// ClassifyFetch determines how request value sits in an outbound URL target.
// Returns URLInternal (exploit), URLDestination (vulnerable), or "" (safe).
func ClassifyFetch(target, value string) string {
	if value == "" || !strings.Contains(target, value) {
		return ""
	}
	parsed, err := url.Parse(target)
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	unsafe := (scheme != "http" && scheme != "https") || IsInternalHost(parsed.Hostname())

	if strings.HasPrefix(target, value) &&
		(strings.Contains(value, "://") || (scheme != "" && scheme != "http" && scheme != "https" && strings.Contains(value, ":"))) {
		if unsafe {
			return URLInternal
		}
		return URLDestination
	}

	hostStart, hostEnd, ok := hostSpan(target, parsed)
	if !ok {
		return ""
	}
	offset := 0
	for {
		rel := strings.Index(target[offset:], value)
		if rel < 0 {
			break
		}
		start := offset + rel
		end := start + len(value)
		if start < hostEnd && end > hostStart {
			before := byte(0)
			if start > 0 {
				before = target[start-1]
			}
			after := byte(0)
			if end < len(target) {
				after = target[end]
			}
			beforeOK := before == 0 || strings.IndexByte("/@.[", before) >= 0
			afterOK := after == 0 || strings.IndexByte("/:.?#]", after) >= 0
			if beforeOK && afterOK {
				if unsafe {
					return URLInternal
				}
				return URLDestination
			}
		}
		offset = start + 1
	}
	return ""
}
