package credential

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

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
