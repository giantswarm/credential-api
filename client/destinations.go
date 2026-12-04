package client

import (
	"net/url"
	"slices"
	"strings"
)

const (
	// DestinationList is the value-less ConfigMap of an organization namespace that says where each
	// of its credentials may be sent: one key per credential Secret, its destinations joined by
	// commas. agent-platform's admission policy takes it as its parameter.
	DestinationList = "credential-destinations"
	// ProviderDestinationPrefix starts the destination of a model that a provider serves.
	ProviderDestinationPrefix = "provider:"
	// EndpointDestinationPrefix starts the destination of a model that an organization serves.
	EndpointDestinationPrefix = "endpoint:"
	// FormatGoogleServiceAccount is the Field format of a Google service account key file.
	FormatGoogleServiceAccount = "google-service-account"
)

// GroupKind names a Kubernetes kind by its API group.
type GroupKind struct {
	Group string
	Kind  string
}

// ConsumerKinds are the kinds that send credentials of their namespace, and that the admission
// policy checks against the namespace's destination list.
var ConsumerKinds = []GroupKind{
	{Group: "muster.giantswarm.io", Kind: "MCPServer"},
	{Group: "api.kagent.dev", Kind: "EgressPolicy"},
	{Group: "api.kagent.dev", Kind: "ModelConfig"},
}

// Reference is a credential Secret an object reads and one destination it sends it to; an empty
// destination is an address that is no origin.
type Reference struct {
	Secret      string
	Destination string
}

// References are the credential Secrets of object, an object of ConsumerKinds as its JSON map, and
// where it sends each, as the admission policy derives them. A reference to a Secret of another
// namespace is left out: admission refuses it.
func References(object map[string]any) []Reference {
	apiVersion, _ := object["apiVersion"].(string)
	kind, _ := object["kind"].(string)
	group, _, grouped := strings.Cut(apiVersion, "/")
	if !grouped {
		group = ""
	}
	namespace := text(object, "metadata", "namespace")
	spec, _ := object["spec"].(map[string]any)
	if spec == nil {
		return nil
	}
	var references []Reference
	add := func(secret, address string) {
		if secret != "" {
			references = append(references, Reference{Secret: secret, Destination: Origin(address)})
		}
	}
	ownRef := func(path ...string) string {
		ref := append(slices.Clone(path), "clientCredentialsSecretRef")
		if other := text(spec, append(slices.Clone(ref), "namespace")...); other != "" && other != namespace {
			return ""
		}
		return text(spec, append(ref, "name")...)
	}
	switch (GroupKind{Group: group, Kind: kind}) {
	case ConsumerKinds[0]:
		address := text(spec, "url")
		headers, _ := spec["headersFrom"].([]any)
		for _, header := range headers {
			fields, ok := header.(map[string]any)
			if !ok || !present(fields, "valueFrom") {
				continue
			}
			if present(fields, "valueFrom", "type") && text(fields, "valueFrom", "type") != "Secret" {
				continue
			}
			add(text(fields, "valueFrom", "name"), address)
		}
		if secret := ownRef("auth", "authorizationServer"); secret != "" {
			for _, field := range []string{"issuer", "tokenEndpoint", "revocationEndpoint"} {
				if present(spec, "auth", "authorizationServer", field) {
					add(secret, text(spec, "auth", "authorizationServer", field))
				}
			}
		}
		if secret := ownRef("auth", "tokenExchange"); secret != "" {
			if enabled, found := field(spec, "auth", "tokenExchange", "enabled"); !found || enabled == true {
				target := address
				if present(spec, "auth", "tokenExchange", "dexTokenEndpoint") {
					target = text(spec, "auth", "tokenExchange", "dexTokenEndpoint")
				}
				add(secret, target)
			}
		}
	case ConsumerKinds[1]:
		destinations, _ := spec["destinations"].([]any)
		for _, destination := range destinations {
			if fields, ok := destination.(map[string]any); ok {
				add(text(fields, "authentication", "secretKeyRef", "name"), text(fields, "origin"))
			}
		}
	case ConsumerKinds[2]:
		secret := text(spec, "apiKeySecret")
		if secret == "" {
			return nil
		}
		if organization, _, named := strings.Cut(text(spec, "model"), "/"); named {
			return []Reference{{Secret: secret, Destination: EndpointDestinationPrefix + organization}}
		}
		return []Reference{{Secret: secret, Destination: ProviderDestinationPrefix + text(spec, "provider")}}
	}
	return references
}

// Origin is the origin of address as the admission policy compares it: lowercase scheme and
// host, without HTTPS's default port; empty when address has no host.
func Origin(address string) string {
	parsed, err := url.ParseRequestURI(address)
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	scheme, host, port := strings.ToLower(parsed.Scheme), strings.ToLower(parsed.Hostname()), parsed.Port()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port == "" || (scheme == "https" && port == "443") {
		return scheme + "://" + host
	}
	return scheme + "://" + host + ":" + port
}

// Entry is the destinations the destination list's data holds for secret, without blanks.
func Entry(data map[string]string, secret string) []string {
	var destinations []string
	for destination := range strings.SplitSeq(data[secret], ",") {
		if destination = strings.TrimSpace(destination); destination != "" {
			destinations = append(destinations, destination)
		}
	}
	return destinations
}

func field(fields map[string]any, path ...string) (any, bool) {
	var value any = fields
	for _, key := range path {
		object, ok := value.(map[string]any)
		if !ok {
			return nil, false
		}
		if value, ok = object[key]; !ok {
			return nil, false
		}
	}
	return value, true
}

func present(fields map[string]any, path ...string) bool {
	_, found := field(fields, path...)
	return found
}

func text(fields map[string]any, path ...string) string {
	value, _ := field(fields, path...)
	s, _ := value.(string)
	return s
}
