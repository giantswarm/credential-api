package credential

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNormalizeConsumersSortsAndDeduplicatesEachConsumerAsGiven(t *testing.T) {
	consumers := []Consumer{
		{Kind: "MCPServer", Name: "a", Destinations: []string{"https://API.example.com/mcp", "https://api.example.com:443/other", "https://API.example.com/mcp"}},
		{Kind: "ModelConfig", Name: "b", Destinations: []string{"provider:OpenAI", "endpoint:acme", "provider:Anthropic"}},
	}
	normalized, err := normalizeConsumers(consumers)
	require.NoError(t, err)
	require.Equal(t, []Consumer{
		{Kind: "MCPServer", Name: "a", Destinations: []string{"https://API.example.com/mcp", "https://api.example.com:443/other"}},
		{Kind: "ModelConfig", Name: "b", Destinations: []string{"endpoint:acme", "provider:Anthropic", "provider:OpenAI"}},
	}, normalized, "destinations are opaque: no case folding, port or path rewriting")
	require.Equal(t, "provider:OpenAI", consumers[1].Destinations[0], "the request is not changed in place")
}

func TestNormalizeConsumersRefusesAnEntryAboveItsLimit(t *testing.T) {
	consumers := make([]Consumer, 0, 64)
	for i := range 3 {
		destinations := make([]string, 0, 64)
		for j := range 64 {
			destinations = append(destinations, strings.Repeat(string(rune('a'+i)), 500)+string(rune('a'+j%26))+string(rune('a'+j/26)))
		}
		consumers = append(consumers, Consumer{Kind: "MCPServer", Name: "x", Destinations: destinations})
	}
	_, err := normalizeConsumers(consumers)
	require.ErrorIs(t, err, errMalformedRequest)
	_, err = normalizeConsumers(consumers[:2])
	require.NoError(t, err, "128 destinations of 502 bytes fit in 64 KiB")
}

func TestNextEntry(t *testing.T) {
	consumers := []Consumer{
		{Kind: "MCPServer", Name: "a", Destinations: []string{"https://api.example.com", "provider:Anthropic"}},
		{Kind: "MCPServer", Name: "b", Destinations: []string{"https://api.example.com", "endpoint:acme"}},
	}
	current := []string{"https://old.example.com", "provider:Anthropic"}
	for _, action := range []string{actionCreate, actionReplace} {
		write := &Operation{Create: Create{Action: action, Consumers: consumers}}
		require.Equal(t, []string{"endpoint:acme", "https://api.example.com", "provider:Anthropic"}, nextEntry(write, current), "%s states every destination and replaces the entry", action)
	}
	addDestinations := &Operation{Create: Create{Action: actionAddDestinations, Consumers: consumers}}
	require.Equal(t, []string{"endpoint:acme", "https://api.example.com", "https://old.example.com", "provider:Anthropic"}, nextEntry(addDestinations, current), "allowing destinations keeps the ones allowed before")
}

func TestEntryFormat(t *testing.T) {
	require.Equal(t, []string{"a", "b"}, parseEntry(" a,,b ,"))
	require.Nil(t, parseEntry(""))
	entry, err := formatEntry([]string{"b", "a", "", "b"})
	require.NoError(t, err)
	require.Equal(t, "a,b", entry)
	_, err = formatEntry([]string{strings.Repeat("a", maxEntry+1)})
	require.ErrorIs(t, err, errMalformedRequest)
}
