package credential

import (
	"context"
	"errors"
	"slices"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"

	"github.com/giantswarm/credential-api/destinations"
)

// normalizeConsumers returns the consumers with every destination in its stored form, sorted and
// without duplicates, and refuses a request whose destinations do not fit in one list entry.
func normalizeConsumers(consumers []Consumer) ([]Consumer, error) {
	normalized := make([]Consumer, 0, len(consumers))
	for _, consumer := range consumers {
		stored := make([]string, 0, len(consumer.Destinations))
		for _, destination := range consumer.Destinations {
			form, err := destinations.Normalize(destination)
			if err != nil {
				return nil, errMalformedRequest
			}
			stored = append(stored, form)
		}
		consumer.Destinations = sortedSet(stored)
		normalized = append(normalized, consumer)
	}
	if _, err := destinations.FormatEntry(confirmedDestinations(normalized)); err != nil {
		return nil, errMalformedRequest
	}
	return normalized, nil
}

// confirmedDestinations is every consumer's destinations, sorted, without duplicates: what the
// person confirms on the page. The consumers are in stored form.
func confirmedDestinations(consumers []Consumer) []string {
	var confirmed []string
	for _, consumer := range consumers {
		confirmed = append(confirmed, consumer.Destinations...)
	}
	return sortedSet(confirmed)
}

// nextEntry is the entry a save leaves: the confirmed destinations, joined with the current entry
// when the operation only adds destinations. A value write states every destination of the
// credential, so its entry replaces the current one; removing a destination never sends a value
// anywhere new.
func nextEntry(operation *Operation, current []string) []string {
	confirmed := confirmedDestinations(operation.Consumers)
	if operation.DestinationsOnly {
		return sortedSet(append(confirmed, current...))
	}
	return confirmed
}

func sortedSet(values []string) []string {
	slices.Sort(values)
	return slices.Compact(values)
}

// current reads the operation's credential's entry from its namespace's list; a missing list is an
// empty one.
func (l *lists) current(ctx context.Context, operation *Operation) ([]string, error) {
	list, err := l.service.admin.CoreV1().ConfigMaps(operation.Namespace).Get(ctx, destinations.ConfigMapName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, refused(errDependencyUnavailable, "destination list read: "+statusReason(err))
	}
	return destinations.List(list.Data).Entry(operation.name()), nil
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
		list, err := lists.Get(ctx, destinations.ConfigMapName, metav1.GetOptions{})
		fresh := apierrors.IsNotFound(err)
		if err != nil && !fresh {
			return err
		}
		if fresh {
			list = &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: destinations.ConfigMapName, Namespace: operation.Namespace}}
		}
		if list.Data == nil {
			list.Data = map[string]string{}
		}
		entries := destinations.List(list.Data)
		entry = nextEntry(operation, entries.Entry(operation.name()))
		if err := entries.Set(operation.name(), entry); err != nil {
			return errMalformedRequest
		}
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
