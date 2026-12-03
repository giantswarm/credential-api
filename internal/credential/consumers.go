package credential

import (
	"context"
	"log/slog"
	"net/url"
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
)

const organizationLabel = "agent-platform.giantswarm.io/organization"

// consumerKinds are the kinds that send a credential Secret of their namespace somewhere. credential-api
// reads them, never writes them; a kind whose API is not served is skipped.
var consumerKinds = []schema.GroupKind{
	{Group: "muster.giantswarm.io", Kind: "MCPServer"},
	{Group: "api.kagent.dev", Kind: "EgressPolicy"},
	{Group: "api.kagent.dev", Kind: "ModelConfig"},
}

// use is one Secret a consumer names and where it sends it.
type use struct {
	secret      string
	destination string
}

// usesOf returns every Secret of its own namespace the consumer names and the destination it
// sends each to, read as agent-platform's credential-destinations admission policy reads them. A
// URL without a host has no destination.
func usesOf(object *unstructured.Unstructured) []use {
	spec, _, _ := unstructured.NestedMap(object.Object, "spec")
	if spec == nil {
		return nil
	}
	text := func(fields map[string]any, path ...string) string {
		value, _, _ := unstructured.NestedFieldNoCopy(fields, path...)
		if value == nil {
			return ""
		}
		if s, ok := value.(string); ok {
			return s
		}
		return ""
	}
	present := func(fields map[string]any, path ...string) bool {
		_, found, _ := unstructured.NestedFieldNoCopy(fields, path...)
		return found
	}
	var uses []use
	add := func(secret, address string) {
		if secret != "" {
			uses = append(uses, use{secret: secret, destination: originOf(address)})
		}
	}
	// A reference to another namespace is refused at admission; it is not this namespace's.
	ownRef := func(fields map[string]any, path ...string) string {
		ref := append(slices.Clone(path), "clientCredentialsSecretRef")
		if namespace := text(fields, append(slices.Clone(ref), "namespace")...); namespace != "" && namespace != object.GetNamespace() {
			return ""
		}
		return text(fields, append(ref, "name")...)
	}
	switch object.GroupVersionKind().GroupKind() {
	case consumerKinds[0]:
		address := text(spec, "url")
		headers, _, _ := unstructured.NestedSlice(spec, "headersFrom")
		for _, header := range headers {
			fields, ok := header.(map[string]any)
			if !ok || !present(fields, "valueFrom") {
				continue
			}
			if kind := text(fields, "valueFrom", "type"); present(fields, "valueFrom", "type") && kind != "Secret" {
				continue
			}
			add(text(fields, "valueFrom", "name"), address)
		}
		if secret := ownRef(spec, "auth", "authorizationServer"); secret != "" {
			for _, field := range []string{"issuer", "tokenEndpoint", "revocationEndpoint"} {
				if present(spec, "auth", "authorizationServer", field) {
					add(secret, text(spec, "auth", "authorizationServer", field))
				}
			}
		}
		if secret := ownRef(spec, "auth", "tokenExchange"); secret != "" {
			enabled, found, _ := unstructured.NestedFieldNoCopy(spec, "auth", "tokenExchange", "enabled")
			if !found || enabled == true {
				target := address
				if present(spec, "auth", "tokenExchange", "dexTokenEndpoint") {
					target = text(spec, "auth", "tokenExchange", "dexTokenEndpoint")
				}
				add(secret, target)
			}
		}
	case consumerKinds[1]:
		destinations, _, _ := unstructured.NestedSlice(spec, "destinations")
		for _, destination := range destinations {
			if fields, ok := destination.(map[string]any); ok {
				add(text(fields, "authentication", "secretKeyRef", "name"), text(fields, "origin"))
			}
		}
	case consumerKinds[2]:
		secret := text(spec, "apiKeySecret")
		if secret == "" {
			return nil
		}
		if organization, _, named := strings.Cut(text(spec, "model"), "/"); named {
			return []use{{secret: secret, destination: endpointDestinationPrefix + organization}}
		}
		return []use{{secret: secret, destination: providerDestinationPrefix + text(spec, "provider")}}
	}
	return uses
}

// originOf spells a URL's origin as the admission policy compares it: the scheme and host name in
// lower case, an IPv6 host in brackets, no port when it is absent or 443 on https. A value that
// does not parse as a URL with a host has none.
func originOf(address string) string {
	parsed, err := url.ParseRequestURI(address)
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	scheme, host, port := strings.ToLower(parsed.Scheme), strings.ToLower(parsed.Hostname()), parsed.Port()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port == "" || (scheme == httpsScheme && port == defaultHTTPSPort) {
		return scheme + "://" + host
	}
	return scheme + "://" + host + ":" + port
}

// seededList is the list a namespace without one starts with: every Secret its consumers name,
// with the destinations they send it to. A namespace without consumers gets an empty list, which
// agent-platform's policy needs before it can refuse.
func seededList(namespace string, consumers []unstructured.Unstructured) *corev1.ConfigMap {
	entries := map[string][]string{}
	for index := range consumers {
		for _, use := range usesOf(&consumers[index]) {
			entries[use.secret] = append(entries[use.secret], use.destination)
		}
	}
	data := make(map[string]string, len(entries))
	for secret, destinations := range entries {
		destinations = slices.DeleteFunc(destinations, func(destination string) bool { return destination == "" })
		slices.Sort(destinations)
		data[secret] = strings.Join(slices.Compact(destinations), ",")
	}
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: destinationList, Namespace: namespace}, Data: data}
}

// lists keeps a destination list in every organization namespace.
type lists struct {
	service   *Service
	consumers dynamic.Interface
	mapper    *restmapper.DeferredDiscoveryRESTMapper
}

// seed creates the list of every organization namespace that has none, from that namespace's
// consumers of the moment, without reading a Secret. An existing list is never changed.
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
	_, err := maps.Get(ctx, destinationList, metav1.GetOptions{})
	if err == nil {
		return nil
	}
	if !apierrors.IsNotFound(err) {
		return refused(errDependencyUnavailable, "destination list read: "+statusReason(err))
	}
	consumers, err := l.consumersOf(ctx, namespace)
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

// consumersOf lists the namespace's objects of every served consumer kind, as credential-api.
func (l *lists) consumersOf(ctx context.Context, namespace string) ([]unstructured.Unstructured, error) {
	var consumers []unstructured.Unstructured
	for _, kind := range consumerKinds {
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

// run seeds at start and every interval until ctx ends.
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
