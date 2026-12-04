package destinations

import (
	"net/url"
	"slices"
	"strings"
)

// GroupKind names a Kubernetes kind by its API group.
type GroupKind struct {
	Group string
	Kind  string
}

var (
	mcpServer    = GroupKind{Group: "muster.giantswarm.io", Kind: "MCPServer"}
	egressPolicy = GroupKind{Group: "api.kagent.dev", Kind: "EgressPolicy"}
	modelConfig  = GroupKind{Group: "api.kagent.dev", Kind: "ModelConfig"}
)

// ConsumerKinds are the kinds whose objects send credentials of their namespace.
func ConsumerKinds() []GroupKind { return []GroupKind{mcpServer, egressPolicy, modelConfig} }

// Reference is a credential Secret an object sends and one destination it sends it to. An empty
// destination is an address without an origin, which no list entry allows.
type Reference struct {
	Secret      string `json:"secret"`
	Destination string `json:"destination,omitempty"`
}

// References are the credential Secrets that object, an object of ConsumerKinds in its JSON form,
// sends and where. A Secret of another namespace is left out: admission refuses the object.
func References(object map[string]any) []Reference {
	spec, _ := object["spec"].(map[string]any)
	if spec == nil {
		return nil
	}
	switch groupKindOf(object) {
	case mcpServer:
		return mcpServerReferences(spec, text(object, "metadata", "namespace"))
	case egressPolicy:
		return egressPolicyReferences(spec)
	case modelConfig:
		return modelConfigReferences(spec)
	}
	return nil
}

func mcpServerReferences(spec map[string]any, namespace string) []Reference {
	var references []Reference
	add := func(secret, address string) {
		if secret != "" {
			references = append(references, Reference{Secret: secret, Destination: origin(address)})
		}
	}
	address := text(spec, "url")
	headers, _ := spec["headersFrom"].([]any)
	for _, header := range headers {
		fields, _ := header.(map[string]any)
		if !present(fields, "valueFrom") || (present(fields, "valueFrom", "type") && text(fields, "valueFrom", "type") != "Secret") {
			continue
		}
		add(text(fields, "valueFrom", "name"), address)
	}
	if secret := ownClientSecret(spec, namespace, "auth", "authorizationServer"); secret != "" {
		for _, endpoint := range []string{"issuer", "tokenEndpoint", "revocationEndpoint"} {
			if present(spec, "auth", "authorizationServer", endpoint) {
				add(secret, text(spec, "auth", "authorizationServer", endpoint))
			}
		}
	}
	if secret := ownClientSecret(spec, namespace, "auth", "tokenExchange"); secret != "" {
		if enabled, found := field(spec, "auth", "tokenExchange", "enabled"); !found || enabled == true {
			target := address
			if present(spec, "auth", "tokenExchange", "dexTokenEndpoint") {
				target = text(spec, "auth", "tokenExchange", "dexTokenEndpoint")
			}
			add(secret, target)
		}
	}
	return references
}

// ownClientSecret is the name of the clientCredentialsSecretRef at path, empty when it names
// another namespace.
func ownClientSecret(spec map[string]any, namespace string, path ...string) string {
	ref := append(slices.Clone(path), "clientCredentialsSecretRef")
	if other := text(spec, append(slices.Clone(ref), "namespace")...); other != "" && other != namespace {
		return ""
	}
	return text(spec, append(ref, "name")...)
}

func egressPolicyReferences(spec map[string]any) []Reference {
	var references []Reference
	destinations, _ := spec["destinations"].([]any)
	for _, destination := range destinations {
		fields, _ := destination.(map[string]any)
		if secret := text(fields, "authentication", "secretKeyRef", "name"); secret != "" {
			references = append(references, Reference{Secret: secret, Destination: origin(text(fields, "origin"))})
		}
	}
	return references
}

func modelConfigReferences(spec map[string]any) []Reference {
	secret := text(spec, "apiKeySecret")
	if secret == "" {
		return nil
	}
	if organization, _, served := strings.Cut(text(spec, "model"), "/"); served {
		return []Reference{{Secret: secret, Destination: endpointPrefix + organization}}
	}
	return []Reference{{Secret: secret, Destination: providerPrefix + text(spec, "provider")}}
}

// origin is the origin of address as the admission policy compares it, empty when address has no
// host.
func origin(address string) string {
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

func groupKindOf(object map[string]any) GroupKind {
	apiVersion, _ := object["apiVersion"].(string)
	group, _, grouped := strings.Cut(apiVersion, "/")
	if !grouped {
		group = ""
	}
	kind, _ := object["kind"].(string)
	return GroupKind{Group: group, Kind: kind}
}

func field(object map[string]any, path ...string) (any, bool) {
	var value any = object
	for _, key := range path {
		fields, ok := value.(map[string]any)
		if !ok {
			return nil, false
		}
		if value, ok = fields[key]; !ok {
			return nil, false
		}
	}
	return value, true
}

func present(object map[string]any, path ...string) bool {
	_, found := field(object, path...)
	return found
}

func text(object map[string]any, path ...string) string {
	value, _ := field(object, path...)
	s, _ := value.(string)
	return s
}
