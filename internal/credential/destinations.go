package credential

import (
	"context"
	"errors"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/client-go/util/retry"

	"github.com/giantswarm/credential-api/destinations"
)

// maxDestination bounds one destination; the destinations module bounds an entry, so a list holds
// many credentials within the 1 MiB ConfigMap limit.
const maxDestination = 512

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

// canonicalConsumers returns the consumers with their destinations sorted and without
// duplicates, and refuses a request whose destinations do not fit in one entry.
func canonicalConsumers(consumers []Consumer) ([]Consumer, error) {
	canonical := make([]Consumer, 0, len(consumers))
	for _, consumer := range consumers {
		consumer.Destinations = sortedSet(slices.Clone(consumer.Destinations))
		canonical = append(canonical, consumer)
	}
	if _, err := destinations.FormatEntry(confirmedDestinations(canonical)); err != nil {
		return nil, errMalformedRequest
	}
	return canonical, nil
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

// nextEntry is the entry a save leaves: the confirmed destinations added to the current entry.
// No save removes a destination, so writing the entry again, after a lost answer or a restart,
// leaves the same list, and an entry written ahead of or without its value never allows more
// than was confirmed.
func nextEntry(operation *Operation, current []string) []string {
	return sortedSet(append(confirmedDestinations(operation.Consumers), current...))
}

func sortedSet(values []string) []string {
	slices.Sort(values)
	return slices.Compact(values)
}

// lists reads and writes the namespaces' destination lists: value-less ConfigMaps named
// destinations.ConfigMapName, one key per credential Secret. The platform creates them;
// credential-api only adds to the key of the Secret a person saves.
type lists struct {
	service *Service
}

func (l *lists) get(ctx context.Context, namespace string) (*corev1.ConfigMap, error) {
	list, err := l.service.admin.CoreV1().ConfigMaps(namespace).Get(ctx, destinations.ConfigMapName, metav1.GetOptions{})
	switch {
	case err == nil:
		return list, nil
	case apierrors.IsNotFound(err):
		return nil, refused(errDestinationListMissing, "destination list missing")
	}
	return nil, refused(errDependencyUnavailable, "destination list read: "+statusReason(err))
}

// exists refuses a save in a namespace without its list.
func (l *lists) exists(ctx context.Context, namespace string) error {
	_, err := l.get(ctx, namespace)
	return err
}

// current reads the operation's credential's entry from its namespace's list.
func (l *lists) current(ctx context.Context, operation *Operation) ([]string, error) {
	list, err := l.get(ctx, operation.Namespace)
	if err != nil {
		return nil, err
	}
	return destinations.ParseEntry(list.Data[operation.name()]), nil
}

// fits refuses an operation whose entry, its confirmed destinations added to the current one, would
// exceed its limit. The list can still fill up before the write; finish reports that.
func (l *lists) fits(ctx context.Context, operation *Operation) error {
	current, err := l.current(ctx, operation)
	if err != nil {
		return err
	}
	if _, err := destinations.FormatEntry(nextEntry(operation, current)); err != nil {
		return refused(errDestinationListFull, "destination list entry above its limit")
	}
	return nil
}

// writeEntry adds the operation's confirmed destinations to its entry in the namespace's list, as
// credential-api, and returns the entry and the list's resource version. It never touches another
// key, never removes a destination and never creates the list, so writing it again leaves the
// same list: every failure is a refusal a later save can repeat.
func (l *lists) writeEntry(ctx context.Context, operation *Operation) ([]string, string, error) {
	maps := l.service.admin.CoreV1().ConfigMaps(operation.Namespace)
	var entry []string
	var version string
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		list, err := l.get(ctx, operation.Namespace)
		if err != nil {
			return err
		}
		if list.Data == nil {
			list.Data = map[string]string{}
		}
		entry = nextEntry(operation, destinations.ParseEntry(list.Data[operation.name()]))
		formatted, err := destinations.FormatEntry(entry)
		if err != nil {
			return refused(errDestinationListFull, "destination list entry above its limit")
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
	case errors.Is(err, errDestinationListFull), errors.Is(err, errDestinationListMissing), errors.Is(err, errDependencyUnavailable):
		return nil, "", err
	case apierrors.IsNotFound(err):
		return nil, "", refused(errDestinationListMissing, "destination list missing")
	case apierrors.IsRequestEntityTooLargeError(err), apierrors.HasStatusCause(err, metav1.CauseType(field.ErrorTypeTooLong)):
		return nil, "", refused(errDestinationListFull, "destination list above the ConfigMap size limit: "+statusReason(err))
	}
	return nil, "", refused(errDependencyUnavailable, "destination list write: "+statusReason(err))
}
