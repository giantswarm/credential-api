package credential

import (
	"context"
	"errors"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/util/retry"
)

const (
	// destinationList is the value-less ConfigMap of an organization namespace that says where each
	// of its credentials may be sent: one key per credential Secret, its destinations joined by
	// commas. agent-platform's admission policy takes it as its parameter.
	destinationList           = "credential-destinations"
	providerDestinationPrefix = "provider:"
	endpointDestinationPrefix = "endpoint:"
	defaultHTTPSPort          = "443"
	// maxEntry bounds one credential's entry, so a namespace's list holds many credentials within
	// the 1 MiB ConfigMap limit.
	maxEntry = 64 << 10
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
// without duplicates, and refuses a request whose destinations do not fit in one list entry.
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
	if len(strings.Join(confirmedDestinations(normalized), ",")) > maxEntry {
		return nil, errMalformedRequest
	}
	return normalized, nil
}

// confirmedDestinations is every consumer's destinations, sorted, without duplicates: what the
// person confirms on the page. The consumers are in stored form.
func confirmedDestinations(consumers []Consumer) []string {
	var destinations []string
	for _, consumer := range consumers {
		destinations = append(destinations, consumer.Destinations...)
	}
	slices.Sort(destinations)
	return slices.Compact(destinations)
}

// entryOf reads one credential's entry of a list: its destinations, without blanks.
func entryOf(list *corev1.ConfigMap, name string) []string {
	if list == nil {
		return nil
	}
	var destinations []string
	for destination := range strings.SplitSeq(list.Data[name], ",") {
		if destination = strings.TrimSpace(destination); destination != "" {
			destinations = append(destinations, destination)
		}
	}
	return destinations
}

// nextEntry is the entry a save leaves: the confirmed destinations, joined with the current entry
// when the operation only adds destinations. A value write states every destination of the
// credential, so its entry replaces the current one; removing a destination never sends a value
// anywhere new.
func nextEntry(operation *Operation, current []string) []string {
	destinations := confirmedDestinations(operation.Consumers)
	if operation.DestinationsOnly {
		destinations = append(destinations, current...)
		slices.Sort(destinations)
		destinations = slices.Compact(destinations)
	}
	return destinations
}

// current reads the operation's credential's entry from its namespace's list; a missing list is an
// empty one.
func (l *lists) current(ctx context.Context, operation *Operation) ([]string, error) {
	list, err := l.service.admin.CoreV1().ConfigMaps(operation.Namespace).Get(ctx, destinationList, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, refused(errDependencyUnavailable, "destination list read: "+statusReason(err))
	}
	return entryOf(list, operation.name()), nil
}

// allow writes the operation's entry to its namespace's list as credential-api and returns the
// entry and the list's resource version. A namespace without a list gets the one its consumers
// need first, so the entry never stands alone. It never touches another key. Every failure is a
// refusal: the entry is set, not added to, so a save that writes it again leaves the same list.
func (l *lists) allow(ctx context.Context, operation *Operation) ([]string, string, error) {
	if err := l.ensure(ctx, operation.Namespace); err != nil {
		return nil, "", err
	}
	lists := l.service.admin.CoreV1().ConfigMaps(operation.Namespace)
	var entry []string
	var version string
	err := retry.OnError(retry.DefaultRetry, func(err error) bool { return apierrors.IsConflict(err) || apierrors.IsAlreadyExists(err) }, func() error {
		list, err := lists.Get(ctx, destinationList, metav1.GetOptions{})
		fresh := apierrors.IsNotFound(err)
		if err != nil && !fresh {
			return err
		}
		if fresh {
			list = &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: destinationList, Namespace: operation.Namespace}}
		}
		entry = nextEntry(operation, entryOf(list, operation.name()))
		value := strings.Join(entry, ",")
		if len(value) > maxEntry {
			return errMalformedRequest
		}
		if list.Data == nil {
			list.Data = map[string]string{}
		}
		list.Data[operation.name()] = value
		var written *corev1.ConfigMap
		if fresh {
			written, err = lists.Create(ctx, list, metav1.CreateOptions{})
		} else {
			written, err = lists.Update(ctx, list, metav1.UpdateOptions{})
		}
		if err == nil {
			version = written.ResourceVersion
		}
		return err
	})
	switch {
	case err == nil:
		return entry, version, nil
	case errors.Is(err, errMalformedRequest):
		return nil, "", refused(errMalformedRequest, "destination list entry above its limit")
	}
	return nil, "", refused(errDependencyUnavailable, "destination list write: "+statusReason(err))
}
