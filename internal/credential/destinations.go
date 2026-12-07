package credential

import (
	"context"
	"errors"
	"slices"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
)

const (
	// maxDestination bounds one destination, and maxEntry one credential's entry, so a list holds
	// many credentials within the 1 MiB ConfigMap limit.
	maxDestination = 512
	maxEntry       = 64 << 10
)

// printable reports whether value is 1 to limit bytes of printable ASCII without whitespace:
// nothing that renders as something else, so a destination the person confirms reads as what is
// stored.
func printable(value string, limit int) bool {
	if value == "" || len(value) > limit {
		return false
	}
	for index := range len(value) {
		if value[index] < 0x21 || value[index] > 0x7e {
			return false
		}
	}
	return true
}

// validDestination accepts a destination credential-api can store and show as given: printable
// ASCII without the comma that separates an entry's destinations.
func validDestination(destination string) bool {
	return printable(destination, maxDestination) && !strings.Contains(destination, ",")
}

// normalizeConsumers returns the consumers with their destinations sorted and without
// duplicates, and refuses a request whose destinations do not fit in one entry.
func normalizeConsumers(consumers []Consumer) ([]Consumer, error) {
	normalized := make([]Consumer, 0, len(consumers))
	for _, consumer := range consumers {
		consumer.Destinations = sortedSet(slices.Clone(consumer.Destinations))
		normalized = append(normalized, consumer)
	}
	if _, err := formatEntry(confirmedDestinations(normalized)); err != nil {
		return nil, errMalformedRequest
	}
	return normalized, nil
}

// confirmedDestinations is every consumer's destinations, sorted, without duplicates: what the
// person confirms on the page.
func confirmedDestinations(consumers []Consumer) []string {
	var confirmed []string
	for _, consumer := range consumers {
		confirmed = append(confirmed, consumer.Destinations...)
	}
	return sortedSet(confirmed)
}

// nextEntry is the entry a save leaves: the confirmed destinations, joined with the current entry
// when the operation only allows destinations. A value write states every destination of the
// credential, so its entry replaces the current one; removing a destination never sends a value
// anywhere new.
func nextEntry(operation *Operation, current []string) []string {
	confirmed := confirmedDestinations(operation.Consumers)
	if operation.addsDestinations() {
		return sortedSet(append(confirmed, current...))
	}
	return confirmed
}

func sortedSet(values []string) []string {
	slices.Sort(values)
	return slices.Compact(values)
}

// parseEntry is the destinations of an entry, without blanks.
func parseEntry(entry string) []string {
	var destinations []string
	for destination := range strings.SplitSeq(entry, ",") {
		if destination = strings.TrimSpace(destination); destination != "" {
			destinations = append(destinations, destination)
		}
	}
	return destinations
}

// formatEntry joins destinations into an entry: sorted, without blanks or duplicates, at most
// maxEntry bytes.
func formatEntry(destinations []string) (string, error) {
	destinations = sortedSet(slices.DeleteFunc(slices.Clone(destinations), func(destination string) bool { return destination == "" }))
	entry := strings.Join(destinations, ",")
	if len(entry) > maxEntry {
		return "", errMalformedRequest
	}
	return entry, nil
}

// lists reads and writes the namespaces' destination lists: value-less ConfigMaps named name,
// one key per credential Secret. The platform creates them; credential-api only changes the key
// of the Secret a person saves.
type lists struct {
	service *Service
	name    string
}

// exists refuses a save in a namespace without its list.
func (l *lists) exists(ctx context.Context, namespace string) error {
	_, err := l.service.admin.CoreV1().ConfigMaps(namespace).Get(ctx, l.name, metav1.GetOptions{})
	return l.readError(err)
}

func (l *lists) readError(err error) error {
	switch {
	case err == nil:
		return nil
	case apierrors.IsNotFound(err):
		return refused(errDestinationListMissing, "destination list missing")
	}
	return refused(errDependencyUnavailable, "destination list read: "+statusReason(err))
}

// current reads the operation's credential's entry from its namespace's list.
func (l *lists) current(ctx context.Context, operation *Operation) ([]string, error) {
	list, err := l.service.admin.CoreV1().ConfigMaps(operation.Namespace).Get(ctx, l.name, metav1.GetOptions{})
	if err := l.readError(err); err != nil {
		return nil, err
	}
	return parseEntry(list.Data[operation.name()]), nil
}

// writeEntry writes the operation's entry to its namespace's list as credential-api and returns the
// entry and the list's resource version. It never touches another key and never creates the list.
// Every failure is a refusal: the entry is set, not added to, so a save that writes it again
// leaves the same list.
func (l *lists) writeEntry(ctx context.Context, operation *Operation) ([]string, string, error) {
	maps := l.service.admin.CoreV1().ConfigMaps(operation.Namespace)
	var entry []string
	var version string
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		list, err := maps.Get(ctx, l.name, metav1.GetOptions{})
		if err := l.readError(err); err != nil {
			return err
		}
		if list.Data == nil {
			list.Data = map[string]string{}
		}
		entry = nextEntry(operation, parseEntry(list.Data[operation.name()]))
		formatted, err := formatEntry(entry)
		if err != nil {
			return refused(errMalformedRequest, "destination list entry above its limit")
		}
		list.Data[operation.name()] = formatted
		written, err := maps.Update(ctx, list, metav1.UpdateOptions{})
		if err == nil {
			version = written.ResourceVersion
		}
		return err
	})
	switch {
	case err == nil:
		return entry, version, nil
	case errors.Is(err, errMalformedRequest), errors.Is(err, errDestinationListMissing), errors.Is(err, errDependencyUnavailable):
		return nil, "", err
	case apierrors.IsNotFound(err):
		return nil, "", refused(errDestinationListMissing, "destination list missing")
	}
	return nil, "", refused(errDependencyUnavailable, "destination list write: "+statusReason(err))
}
