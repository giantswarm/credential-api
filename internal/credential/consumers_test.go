package credential

import (
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func consumer(apiVersion, kind, name string, spec map[string]any) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": map[string]any{"name": name, "namespace": "tenant"}, "spec": spec}}
}

func TestUsesOfReadsEachKindAsTheAdmissionPolicy(t *testing.T) {
	for _, test := range []struct {
		name       string
		object     unstructured.Unstructured
		references []credentialReference
	}{
		{
			name: "MCPServer headers, authorization server and token exchange",
			object: consumer("muster.giantswarm.io/v1alpha1", "MCPServer", "jira", map[string]any{
				"url": "https://MCP.example.com:443/mcp",
				"headersFrom": []any{
					map[string]any{"name": "Authorization", "valueFrom": map[string]any{"name": "tenant-credential-connector-a"}},
					map[string]any{"name": "X-Typed", "valueFrom": map[string]any{"name": "tenant-credential-connector-b", "type": "Secret"}},
					map[string]any{"name": "X-Map", "valueFrom": map[string]any{"name": "settings", "type": "ConfigMap"}},
					map[string]any{"name": "X-Plain", "value": "literal"},
				},
				"auth": map[string]any{
					"authorizationServer": map[string]any{"issuer": "https://idp.example.com/realms/a", "tokenEndpoint": "https://idp.example.com:8443/token", "clientCredentialsSecretRef": map[string]any{"name": "tenant-credential-connector-client"}}, // #nosec G101 -- Secret names, not credentials.
					"tokenExchange":       map[string]any{"dexTokenEndpoint": "https://dex.example.com/token", "clientCredentialsSecretRef": map[string]any{"name": "tenant-credential-connector-exchange"}},                                               // #nosec G101 -- Secret names, not credentials.
				},
			}),
			references: []credentialReference{
				{secret: "tenant-credential-connector-a", destination: "https://mcp.example.com"},           // #nosec G101 -- Secret names, not credentials.
				{secret: "tenant-credential-connector-b", destination: "https://mcp.example.com"},           // #nosec G101 -- Secret names, not credentials.
				{secret: "tenant-credential-connector-client", destination: "https://idp.example.com"},      // #nosec G101 -- Secret names, not credentials.
				{secret: "tenant-credential-connector-client", destination: "https://idp.example.com:8443"}, // #nosec G101 -- Secret names, not credentials.
				{secret: "tenant-credential-connector-exchange", destination: "https://dex.example.com"},    // #nosec G101 -- Secret names, not credentials.
			},
		},
		{
			name: "MCPServer disabled exchange and another namespace's client send nothing",
			object: consumer("muster.giantswarm.io/v1alpha1", "MCPServer", "jira", map[string]any{
				"url": "https://mcp.example.com",
				"auth": map[string]any{
					"authorizationServer": map[string]any{"issuer": "https://idp.example.com", "clientCredentialsSecretRef": map[string]any{"name": "shared", "namespace": "elsewhere"}},
					"tokenExchange":       map[string]any{"enabled": false, "clientCredentialsSecretRef": map[string]any{"name": "tenant-credential-connector-exchange"}},
				},
			}),
		},
		{
			name: "MCPServer token exchange without its own endpoint references the server URL",
			object: consumer("muster.giantswarm.io/v1alpha1", "MCPServer", "jira", map[string]any{
				"url":  "https://mcp.example.com/mcp",
				"auth": map[string]any{"tokenExchange": map[string]any{"enabled": true, "clientCredentialsSecretRef": map[string]any{"name": "exchange"}}},
			}),
			references: []credentialReference{{secret: "exchange", destination: "https://mcp.example.com"}},
		},
		{
			name: "EgressPolicy destinations with and without an origin",
			object: consumer("api.kagent.dev/v1alpha2", "EgressPolicy", "egress", map[string]any{"destinations": []any{
				map[string]any{"origin": "https://api.github.com", "authentication": map[string]any{"secretKeyRef": map[string]any{"name": "tenant-credential-egress-github", "key": "token"}}},
				map[string]any{"authentication": map[string]any{"secretKeyRef": map[string]any{"name": "tenant-credential-egress-bare"}}},
				map[string]any{"origin": "https://open.example.com"},
			}}),
			references: []credentialReference{{secret: "tenant-credential-egress-github", destination: "https://api.github.com"}, {secret: "tenant-credential-egress-bare"}}, // #nosec G101 -- Secret names, not credentials.
		},
		{
			name:       "ModelConfig provider",
			object:     consumer("api.kagent.dev/v1alpha2", "ModelConfig", "sonnet", map[string]any{"provider": "Anthropic", "model": "claude-sonnet", "apiKeySecret": "tenant-credential-claude-sonnet"}), // #nosec G101 -- Secret names, not credentials.
			references: []credentialReference{{secret: "tenant-credential-claude-sonnet", destination: "provider:Anthropic"}},                                                                              // #nosec G101 -- Secret names, not credentials.
		},
		{
			name:       "ModelConfig organization endpoint",
			object:     consumer("api.kagent.dev/v1alpha2", "ModelConfig", "own", map[string]any{"provider": "OpenAI", "model": "acme/llama", "apiKeySecret": "tenant-credential-model-own"}), // #nosec G101 -- Secret names, not credentials.
			references: []credentialReference{{secret: "tenant-credential-model-own", destination: "endpoint:acme"}},                                                                          // #nosec G101 -- Secret names, not credentials.
		},
		{
			name:   "ModelConfig without a key",
			object: consumer("api.kagent.dev/v1alpha2", "ModelConfig", "keyless", map[string]any{"provider": "Ollama", "model": "llama"}),
		},
		{
			name:   "another kind",
			object: consumer("v1", "ConfigMap", "other", map[string]any{"apiKeySecret": "x"}),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.references, credentialReferencesOf(&test.object))
		})
	}
}

func TestOriginOfSpellsTheAdmissionPolicysOrigin(t *testing.T) {
	for raw, want := range map[string]string{
		"https://API.example.com/v1":     "https://api.example.com",
		"https://api.example.com:443":    "https://api.example.com",
		"https://api.example.com:8443/x": "https://api.example.com:8443",
		"http://api.example.com:443":     "http://api.example.com:443",
		"HTTP://api.example.com":         "http://api.example.com",
		"https://[2001:DB8::1]:8443/x":   "https://[2001:db8::1]:8443",
		"":                               "",
		"api.example.com":                "",
		"https:///path":                  "",
	} {
		require.Equal(t, want, originOf(raw), raw)
	}
}

func TestSeededListHoldsEveryConsumersSecretOnce(t *testing.T) {
	list := seededList("tenant", []unstructured.Unstructured{
		consumer("api.kagent.dev/v1alpha2", "ModelConfig", "a", map[string]any{"provider": "Anthropic", "apiKeySecret": "tenant-credential-claude-sonnet"}), // #nosec G101 -- Secret names, not credentials.
		consumer("api.kagent.dev/v1alpha2", "ModelConfig", "b", map[string]any{"provider": "Anthropic", "apiKeySecret": "tenant-credential-claude-sonnet"}), // #nosec G101 -- Secret names, not credentials.
		consumer("api.kagent.dev/v1alpha2", "ModelConfig", "c", map[string]any{"provider": "OpenAI", "apiKeySecret": "tenant-credential-claude-sonnet"}),    // #nosec G101 -- Secret names, not credentials.
		consumer("api.kagent.dev/v1alpha2", "EgressPolicy", "d", map[string]any{"destinations": []any{map[string]any{"authentication": map[string]any{"secretKeyRef": map[string]any{"name": "no-origin"}}}}}),
	})
	require.Equal(t, destinationList, list.Name)
	require.Equal(t, "tenant", list.Namespace)
	require.Equal(t, map[string]string{"tenant-credential-claude-sonnet": "provider:Anthropic,provider:OpenAI", "no-origin": ""}, list.Data) // #nosec G101 -- Secret names, not credentials.
	require.Empty(t, seededList("empty", nil).Data, "a namespace without consumers gets an empty list")
}
