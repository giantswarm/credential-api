package destinations

import (
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const (
	providerPrefix   = "provider:"
	endpointPrefix   = "endpoint:"
	httpsScheme      = "https"
	defaultHTTPSPort = "443"
)

// ErrInvalidDestination refuses a destination that has no stored form.
var ErrInvalidDestination = errors.New("invalid credential destination")

var (
	providerName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,63}$`)
	// dnsLabel and dnsSubdomain are Kubernetes' RFC 1123 label and subdomain.
	dnsLabel     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	dnsSubdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
)

// Normalize is raw in its stored form, or ErrInvalidDestination. A stored form holds no comma and is
// its own stored form.
func Normalize(raw string) (string, error) {
	if name, ok := strings.CutPrefix(raw, providerPrefix); ok {
		if !providerName.MatchString(name) {
			return "", ErrInvalidDestination
		}
		return raw, nil
	}
	if organization, ok := strings.CutPrefix(raw, endpointPrefix); ok {
		if !dnsLabel.MatchString(organization) {
			return "", ErrInvalidDestination
		}
		return raw, nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != httpsScheme || parsed.Opaque != "" || parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", ErrInvalidDestination
	}
	host := strings.ToLower(parsed.Hostname())
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
		if ip.To4() == nil {
			host = "[" + host + "]"
		}
	} else if len(host) > 253 || !dnsSubdomain.MatchString(host) {
		return "", ErrInvalidDestination
	}
	if port := parsed.Port(); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			return "", ErrInvalidDestination
		}
		if port = strconv.FormatUint(number, 10); port != defaultHTTPSPort {
			host += ":" + port
		}
	} else if strings.HasSuffix(parsed.Host, ":") {
		return "", ErrInvalidDestination
	}
	return httpsScheme + "://" + host, nil
}
