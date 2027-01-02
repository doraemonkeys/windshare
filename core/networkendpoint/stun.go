package networkendpoint

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/windshare/windshare/core/urlhost"
)

const (
	stunScheme      = "stun:"
	defaultSTUNPort = "3478"
)

// STUNTarget keeps the resolver host separate from the brackets used in a URI.
type STUNTarget struct {
	host string
	port uint16
}

func (t STUNTarget) Host() string { return t.host }
func (t STUNTarget) Port() uint16 { return t.port }

func (t STUNTarget) URL() string {
	host := t.host
	if strings.ContainsRune(host, ':') {
		host = "[" + host + "]"
	}
	return stunScheme + host + ":" + strconv.FormatUint(uint64(t.port), 10)
}

// NormalizeSTUN returns the canonical spelling used for catalog identity.
func NormalizeSTUN(raw string) (string, error) {
	target, err := ParseSTUN(raw)
	if err != nil {
		return "", err
	}
	return target.URL(), nil
}

// ParseSTUN requires the explicit port shared by native and browser catalogs.
func ParseSTUN(raw string) (STUNTarget, error) {
	return parseSTUN(raw, "")
}

// ParseSTUNWithDefaultPort allows the RFC 7064 shorthand for direct discovery.
func ParseSTUNWithDefaultPort(raw string) (STUNTarget, error) {
	return parseSTUN(raw, defaultSTUNPort)
}

func parseSTUN(raw, defaultPort string) (STUNTarget, error) {
	if len(raw) < len(stunScheme) || !strings.EqualFold(raw[:len(stunScheme)], stunScheme) || strings.ContainsAny(raw, "/?#@\\ \t\r\n") {
		return STUNTarget{}, fmt.Errorf("%w: STUN spelling", ErrInvalid)
	}
	parsed, err := url.Parse("stun://" + raw[len(stunScheme):])
	if err != nil || parsed.Hostname() == "" || strings.HasSuffix(parsed.Host, ":") {
		return STUNTarget{}, fmt.Errorf("%w: STUN authority", ErrInvalid)
	}
	if strings.ContainsRune(parsed.Hostname(), ':') && !strings.HasPrefix(parsed.Host, "[") {
		return STUNTarget{}, fmt.Errorf("%w: STUN IPv6 brackets", ErrInvalid)
	}
	portText := parsed.Port()
	if portText == "" {
		portText = defaultPort
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return STUNTarget{}, fmt.Errorf("%w: STUN port", ErrInvalid)
	}
	host, err := normalizeICEHost(parsed)
	if err != nil {
		return STUNTarget{}, err
	}
	return STUNTarget{host: host, port: uint16(port)}, nil
}

// ValidICEHost checks the same IP-literal and DNS spelling on direct and TURN paths.
func ValidICEHost(host string) bool {
	u := &url.URL{Host: host}
	if host == "" || u.Port() != "" || strings.HasPrefix(host, "[") != strings.Contains(host, ":") || strings.HasPrefix(host, "[") != strings.HasSuffix(host, "]") {
		return false
	}
	_, err := normalizeICEHost(u)
	return err == nil
}

func normalizeICEHost(parsed *url.URL) (string, error) {
	if err := urlhost.Normalize(parsed); err != nil {
		return "", fmt.Errorf("%w: STUN host", ErrInvalid)
	}
	bracketed := strings.HasPrefix(parsed.Host, "[")
	host := strings.ToLower(parsed.Hostname())
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" && bracketed == ip.Is6() {
		host = ip.Unmap().String()
	} else if bracketed {
		return "", fmt.Errorf("%w: bracketed STUN host must be an IPv6 literal", ErrInvalid)
	} else if err := ValidateDNSHost(host); err != nil {
		return "", err
	}
	return host, nil
}
