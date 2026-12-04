package credential

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/restmapper"

	"github.com/giantswarm/credential-api/client"
)

const organizationLabel = "agent-platform.giantswarm.io/organization"

// Deny requires a ConfigMap even when no consumer references credentials.
func seededList(namespace string, consumers []unstructured.Unstructured) *corev1.ConfigMap {
	entries := map[string][]string{}
	for index := range consumers {
		for _, reference := range client.References(consumers[index].Object) {
			entries[reference.Secret] = append(entries[reference.Secret], reference.Destination)
		}
	}
	data := make(map[string]string, len(entries))
	for secret, destinations := range entries {
		destinations = slices.DeleteFunc(destinations, func(destination string) bool { return destination == "" })
		slices.Sort(destinations)
		data[secret] = strings.Join(slices.Compact(destinations), ",")
	}
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: client.DestinationList, Namespace: namespace}, Data: data}
}

type lists struct {
	service   *Service
	consumers dynamic.Interface
	mapper    *restmapper.DeferredDiscoveryRESTMapper
}

// Existing lists contain authorization decisions and must never be expanded by seeding.
func (l *lists) seed(ctx context.Context) {
	namespaces, err := l.service.admin.CoreV1().Namespaces().List(ctx, metav1.ListOptions{LabelSelector: organizationLabel})
	if err != nil {
		slog.Warn("list organization namespaces", "error", statusReason(err))
		return
	}
	for _, namespace := range namespaces.Items {
		if namespace.Name == l.service.configuration.PlatformNamespace || namespace.DeletionTimestamp != nil {
			continue
		}
		if err := l.ensure(ctx, namespace.Name); err != nil {
			slog.Warn("seed credential destination list", "namespace", namespace.Name, "error", reasonOf(err))
		}
	}
}

func (l *lists) ensure(ctx context.Context, namespace string) error {
	maps := l.service.admin.CoreV1().ConfigMaps(namespace)
	_, err := maps.Get(ctx, client.DestinationList, metav1.GetOptions{})
	if err == nil {
		return nil
	}
	if !apierrors.IsNotFound(err) {
		return refused(errDependencyUnavailable, "destination list read: "+statusReason(err))
	}
	consumers, err := l.listConsumers(ctx, namespace)
	if err != nil {
		return err
	}
	list := seededList(namespace, consumers)
	_, err = maps.Create(ctx, list, metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		return nil
	}
	if err != nil {
		return refused(errDependencyUnavailable, "destination list create: "+statusReason(err))
	}
	slog.Info("credential destination list created", "namespace", namespace, "credentials", len(list.Data))
	return nil
}

func (l *lists) listConsumers(ctx context.Context, namespace string) ([]unstructured.Unstructured, error) {
	var consumers []unstructured.Unstructured
	for _, consumerKind := range client.ConsumerKinds {
		kind := schema.GroupKind(consumerKind)
		mapping, err := l.mapper.RESTMappingWithContext(ctx, kind)
		if meta.IsNoMatchError(err) {
			// The cached discovery may predate the kind's CRD.
			l.mapper.ResetWithContext(ctx)
			mapping, err = l.mapper.RESTMappingWithContext(ctx, kind)
		}
		if meta.IsNoMatchError(err) {
			continue
		}
		if err != nil {
			return nil, refused(errDependencyUnavailable, "consumer kind "+kind.String()+" not mapped")
		}
		items, err := l.consumers.Resource(mapping.Resource).Namespace(namespace).List(ctx, metav1.ListOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, refused(errDependencyUnavailable, "consumer list "+kind.String()+": "+statusReason(err))
		}
		consumers = append(consumers, items.Items...)
	}
	return consumers, nil
}

func (l *lists) run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		l.seed(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
