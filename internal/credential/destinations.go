package credential

import (
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	// #nosec G101 -- A label key, not a credential.
	credentialLabel               = "credential.giantswarm.io/credential"
	allowedDestinationsAnnotation = "credential.giantswarm.io/allowed-destinations"
	providerDestinationPrefix     = "provider:"
	endpointDestinationPrefix     = "endpoint:"
	defaultHTTPSPort              = "443"
	// maxAllowedDestinations bounds the annotation well below the API server's 256 KiB limit on all
	// of an object's annotations.
	maxAllowedDestinations = 64 << 10
)

var providerName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,63}$`)

// normalizeDestination returns the one form a destination is stored and compared in: the origin of
// an HTTPS address, with a lowercase host and no default port, or a model's provider:<Name> or
// endpoint:<organization>. No form holds a comma.
func normalizeDestination(raw string) (string, error) {
	if name, ok := strings.CutPrefix(raw, providerDestinationPrefix); ok {
		if !providerName.MatchString(name) {
			return "", errMalformedRequest
		}
		return raw, nil
	}
	if organization, ok := strings.CutPrefix(raw, endpointDestinationPrefix); ok {
		if len(validation.IsDNS1123Label(organization)) > 0 {
			return "", errMalformedRequest
		}
		return raw, nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != httpsScheme || parsed.Opaque != "" || parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", errMalformedRequest
	}
	host := strings.ToLower(parsed.Hostname())
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil {
			host = "[" + ip.String() + "]"
		} else {
			host = ip.String()
		}
	} else if host == "" || len(validation.IsDNS1123Subdomain(host)) > 0 {
		return "", errMalformedRequest
	}
	if port := parsed.Port(); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			return "", errMalformedRequest
		}
		if port = strconv.FormatUint(number, 10); port != defaultHTTPSPort {
			host += ":" + port
		}
	} else if strings.HasSuffix(parsed.Host, ":") {
		return "", errMalformedRequest
	}
	return httpsScheme + "://" + host, nil
}

// normalizeConsumers returns the consumers with every destination in its stored form, sorted and
// without duplicates, and refuses a request whose allowed destinations do not fit on the Secret.
func normalizeConsumers(consumers []Consumer) ([]Consumer, error) {
	normalized := make([]Consumer, 0, len(consumers))
	for _, consumer := range consumers {
		destinations := make([]string, 0, len(consumer.Destinations))
		for _, destination := range consumer.Destinations {
			stored, err := normalizeDestination(destination)
			if err != nil {
				return nil, err
			}
			destinations = append(destinations, stored)
		}
		slices.Sort(destinations)
		consumer.Destinations = slices.Compact(destinations)
		normalized = append(normalized, consumer)
	}
	allowed, err := allowedDestinations(normalized)
	if err != nil {
		return nil, err
	}
	if len(allowed) > maxAllowedDestinations {
		return nil, errMalformedRequest
	}
	return normalized, nil
}

// allowedDestinations is the allowed-destinations annotation's value: every consumer's
// destinations in stored form, sorted, without duplicates, joined by commas.
func allowedDestinations(consumers []Consumer) (string, error) {
	var destinations []string
	for _, consumer := range consumers {
		for _, destination := range consumer.Destinations {
			stored, err := normalizeDestination(destination)
			if err != nil {
				return "", err
			}
			destinations = append(destinations, stored)
		}
	}
	slices.Sort(destinations)
	return strings.Join(slices.Compact(destinations), ","), nil
}

// credentialMetadata is the label and annotation every credential Secret carries in both modes:
// the label selects it as a parameter of the destination admission policy, and the annotation
// lists the destinations its value may be sent to.
func credentialMetadata(operation *Operation) (labels, annotations map[string]string, err error) {
	allowed, err := allowedDestinations(operation.Consumers)
	if err != nil {
		return nil, nil, err
	}
	return map[string]string{credentialLabel: labelEnabled}, map[string]string{allowedDestinationsAnnotation: allowed}, nil
}
