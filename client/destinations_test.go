package client

import (
	"reflect"
	"testing"
)

func consumer(apiVersion, kind, name string, spec map[string]any) map[string]any {
	return map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": map[string]any{"name": name, "namespace": "tenant"}, "spec": spec}
}

func TestReferencesReadsEachKindAsTheAdmissionPolicy(t *testing.T) {
	for _, test := range []struct {
		name       string
		object     map[string]any
		references []Reference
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
			references: []Reference{
				{Secret: "tenant-credential-connector-a", Destination: "https://mcp.example.com"},           // #nosec G101 -- Secret names, not credentials.
				{Secret: "tenant-credential-connector-b", Destination: "https://mcp.example.com"},           // #nosec G101 -- Secret names, not credentials.
				{Secret: "tenant-credential-connector-client", Destination: "https://idp.example.com"},      // #nosec G101 -- Secret names, not credentials.
				{Secret: "tenant-credential-connector-client", Destination: "https://idp.example.com:8443"}, // #nosec G101 -- Secret names, not credentials.
				{Secret: "tenant-credential-connector-exchange", Destination: "https://dex.example.com"},    // #nosec G101 -- Secret names, not credentials.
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
			references: []Reference{{Secret: "exchange", Destination: "https://mcp.example.com"}},
		},
		{
			name: "EgressPolicy destinations with and without an origin",
			object: consumer("api.kagent.dev/v1alpha2", "EgressPolicy", "egress", map[string]any{"destinations": []any{
				map[string]any{"origin": "https://api.github.com", "authentication": map[string]any{"secretKeyRef": map[string]any{"name": "tenant-credential-egress-github", "key": "token"}}},
				map[string]any{"authentication": map[string]any{"secretKeyRef": map[string]any{"name": "tenant-credential-egress-bare"}}},
				map[string]any{"origin": "https://open.example.com"},
			}}),
			references: []Reference{{Secret: "tenant-credential-egress-github", Destination: "https://api.github.com"}, {Secret: "tenant-credential-egress-bare"}}, // #nosec G101 -- Secret names, not credentials.
		},
		{
			name:       "ModelConfig provider",
			object:     consumer("api.kagent.dev/v1alpha2", "ModelConfig", "sonnet", map[string]any{"provider": "Anthropic", "model": "claude-sonnet", "apiKeySecret": "tenant-credential-claude-sonnet"}), // #nosec G101 -- Secret names, not credentials.
			references: []Reference{{Secret: "tenant-credential-claude-sonnet", Destination: "provider:Anthropic"}},                                                                                        // #nosec G101 -- Secret names, not credentials.
		},
		{
			name:       "ModelConfig organization endpoint",
			object:     consumer("api.kagent.dev/v1alpha2", "ModelConfig", "own", map[string]any{"provider": "OpenAI", "model": "acme/llama", "apiKeySecret": "tenant-credential-model-own"}), // #nosec G101 -- Secret names, not credentials.
			references: []Reference{{Secret: "tenant-credential-model-own", Destination: "endpoint:acme"}},                                                                                    // #nosec G101 -- Secret names, not credentials.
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
			if got := References(test.object); !reflect.DeepEqual(got, test.references) {
				t.Fatalf("References() = %#v, want %#v", got, test.references)
			}
		})
	}
}

func TestOriginSpellsTheAdmissionPolicysOrigin(t *testing.T) {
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
		if got := Origin(raw); got != want {
			t.Errorf("Origin(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestEntryReadsOneKey(t *testing.T) {
	data := map[string]string{"a": " https://api.example.com , provider:Anthropic,,", "b": "endpoint:acme"}
	if got, want := Entry(data, "a"), []string{"https://api.example.com", "provider:Anthropic"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Entry(a) = %#v, want %#v", got, want)
	}
	if got := Entry(data, "c"); got != nil {
		t.Fatalf("Entry(c) = %#v, want nil", got)
	}
	if got := Entry(nil, "a"); got != nil {
		t.Fatalf("Entry(nil) = %#v, want nil", got)
	}
}
