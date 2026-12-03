package credential

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

func TestNormalizeDestination(t *testing.T) {
	for raw, want := range map[string]string{
		"https://api.example.com":                   "https://api.example.com",
		"https://API.Example.COM/v1/messages":       "https://api.example.com",
		"HTTPS://api.example.com/":                  "https://api.example.com",
		"https://api.example.com:443/v1":            "https://api.example.com",
		"https://api.example.com:0443":              "https://api.example.com",
		"https://api.example.com:8443/path":         "https://api.example.com:8443",
		"https://10.0.0.1:8443":                     "https://10.0.0.1:8443",
		"https://[2001:DB8::1]/x":                   "https://[2001:db8::1]",
		"https://[2001:db8::1]:8443":                "https://[2001:db8::1]:8443",
		"provider:Anthropic":                        "provider:Anthropic",
		"provider:AzureOpenAI":                      "provider:AzureOpenAI",
		"provider:" + "A" + strings.Repeat("b", 63): "provider:A" + strings.Repeat("b", 63),
		"endpoint:acme":                             "endpoint:acme",
		"endpoint:org-a":                            "endpoint:org-a",
	} {
		t.Run(raw, func(t *testing.T) {
			got, err := normalizeDestination(raw)
			require.NoError(t, err)
			require.Equal(t, want, got)
			again, err := normalizeDestination(got)
			require.NoError(t, err)
			require.Equal(t, got, again, "the stored form is its own stored form")
		})
	}
}

func TestNormalizeDestinationRefuses(t *testing.T) {
	for _, raw := range []string{
		"",
		"http://api.example.com",
		"https://",
		"https:api.example.com",
		"https://user@api.example.com",
		"https://user:secret@api.example.com",
		"https://api.example.com?",
		"https://api.example.com/?key=value",
		"https://api.example.com/#fragment",
		"https://api.example.com:",
		"https://api.example.com:0",
		"https://api.example.com:65536",
		"https://api.example.com:https",
		"https://api_example.com",
		"https://api.example.com.",
		"https://bücher.example",
		"https://a,b.example.com",
		"https://[fe80::1%25eth0]",
		"api.example.com",
		"provider:",
		"provider:1Password",
		"provider:Open-AI",
		"provider:Open,AI",
		"provider:Anthropic ",
		"provider:A" + strings.Repeat("b", 64),
		"Provider:Anthropic",
		"endpoint:",
		"endpoint:Acme",
		"endpoint:acme.example",
		"endpoint:acme,other",
		"endpoint:-acme",
		"endpoint:" + strings.Repeat("a", 64),
		"model:acme",
	} {
		t.Run(raw, func(t *testing.T) {
			_, err := normalizeDestination(raw)
			require.ErrorIs(t, err, errMalformedRequest)
		})
	}
}

func TestNormalizeConsumersSortsAndDeduplicatesEachConsumer(t *testing.T) {
	consumers := []Consumer{
		{Kind: "MCPServer", Name: "a", Destinations: []string{"https://API.example.com/mcp", "https://api.example.com:443/other"}},
		{Kind: "ModelConfig", Name: "b", Destinations: []string{"provider:OpenAI", "endpoint:acme", "provider:Anthropic"}},
	}
	normalized, err := normalizeConsumers(consumers)
	require.NoError(t, err)
	require.Equal(t, []Consumer{
		{Kind: "MCPServer", Name: "a", Destinations: []string{"https://api.example.com"}},
		{Kind: "ModelConfig", Name: "b", Destinations: []string{"endpoint:acme", "provider:Anthropic", "provider:OpenAI"}},
	}, normalized)
	require.Equal(t, "https://API.example.com/mcp", consumers[0].Destinations[0], "the request is not changed in place")
}

func TestNormalizeConsumersRefusesAnEntryAboveItsLimit(t *testing.T) {
	consumers := make([]Consumer, 0, 64)
	for i := range 64 {
		destinations := make([]string, 0, 64)
		for j := range 64 {
			destinations = append(destinations, "https://"+strings.Repeat("a", 20)+"-"+string(rune('a'+i%26))+string(rune('a'+i/26))+"-"+string(rune('a'+j%26))+string(rune('a'+j/26))+".example.com")
		}
		consumers = append(consumers, Consumer{Kind: "MCPServer", Name: "x", Destinations: destinations})
	}
	_, err := normalizeConsumers(consumers)
	require.ErrorIs(t, err, errMalformedRequest)
}

func TestNextEntry(t *testing.T) {
	consumers := []Consumer{
		{Kind: "MCPServer", Name: "a", Destinations: []string{"https://api.example.com", "provider:Anthropic"}},
		{Kind: "MCPServer", Name: "b", Destinations: []string{"https://api.example.com", "endpoint:acme"}},
	}
	current := []string{"https://old.example.com", "provider:Anthropic"}
	write := &Operation{Create: Create{Consumers: consumers}}
	require.Equal(t, []string{"endpoint:acme", "https://api.example.com", "provider:Anthropic"}, nextEntry(write, current), "a value write states every destination and replaces the entry")
	add := &Operation{Create: Create{Consumers: consumers, DestinationsOnly: true}}
	require.Equal(t, []string{"endpoint:acme", "https://api.example.com", "https://old.example.com", "provider:Anthropic"}, nextEntry(add, current), "adding destinations keeps the ones allowed before")
}

func TestEntryOfReadsOneKey(t *testing.T) {
	list := &corev1.ConfigMap{Data: map[string]string{"a": " https://api.example.com , provider:Anthropic,,", "b": "endpoint:acme"}}
	require.Equal(t, []string{"https://api.example.com", "provider:Anthropic"}, entryOf(list, "a"))
	require.Empty(t, entryOf(list, "c"))
	require.Empty(t, entryOf(nil, "a"))
}
